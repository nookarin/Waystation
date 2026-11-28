package board

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"github.com/nookarin/waystation/internal/accounts"
	"github.com/nookarin/waystation/internal/lockers"
)

const davPrefix = "/dav"

// davAuthTTL bounds how long a verified username+password is remembered. Argon2
// is deliberately slow and rclone sends many requests, so without a short cache
// every request would cost ~100 ms and 64 MiB.
const davAuthTTL = 60 * time.Second

type davAuth struct {
	mu    sync.Mutex
	known map[string]davEntry
	// srv holds one webdav.Handler (and so one LockSystem) per user: a LOCK, even
	// with Depth: infinity, must never affect or reveal another user's locker.
	srv map[string]*webdav.Handler
}

type davEntry struct {
	userID string
	expiry time.Time
}

// forget drops cached credentials for a user (password reset, account change),
// so the old password stops working immediately instead of after davAuthTTL.
func (d *davAuth) forget(userID string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, e := range d.known {
		if e.userID == userID {
			delete(d.known, k)
		}
	}
}

// davHandlerFor returns the user's own WebDAV handler, creating it on first use.
func (b *Board) davHandlerFor(uid string) *webdav.Handler {
	b.dav.mu.Lock()
	defer b.dav.mu.Unlock()
	if h, ok := b.dav.srv[uid]; ok {
		return h
	}
	h := &webdav.Handler{
		Prefix:     davPrefix,
		FileSystem: davFS{b: b},
		LockSystem: webdav.NewMemLS(),
		Logger: func(r *http.Request, err error) {
			if err != nil {
				b.log.Debug("webdav", "method", r.Method, "path", r.URL.Path, "err", err)
			}
		},
	}
	b.dav.srv[uid] = h
	return h
}

func (b *Board) registerDAV(mux *http.ServeMux) {
	b.dav = &davAuth{known: map[string]davEntry{}, srv: map[string]*webdav.Handler{}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := b.davUser(w, r)
		if !ok {
			return
		}
		if max := b.cfg.MaxUploadBytes; max > 0 && r.Method == http.MethodPut && r.ContentLength > max {
			http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
			return
		}
		// LCK-7: WebDAV content is for sync clients, never for rendering in a browser.
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Content-Security-Policy", "sandbox; default-src 'none'")
		hd.Set("Content-Disposition", "attachment")
		// MOVE/COPY name the target with a full URL that includes any reverse-proxy
		// prefix, which the app never sees; strip it.
		if dst := r.Header.Get("Destination"); dst != "" && b.cfg.BasePath != "" {
			if u, err := url.Parse(dst); err == nil && strings.HasPrefix(u.Path, b.cfg.BasePath+"/") {
				u.Path = strings.TrimPrefix(u.Path, b.cfg.BasePath)
				u.RawPath = ""
				r.Header.Set("Destination", u.String())
			}
		}
		b.davHandlerFor(uid).ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), davUserKey{}, uid)))
	})
	mux.Handle(davPrefix, h)
	mux.Handle(davPrefix+"/", h)
}

type davUserKey struct{}

// davUser authenticates a WebDAV request with HTTP Basic credentials, applying
// the same per-address and per-account lockouts as the login form.
func (b *Board) davUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	fail := func(code int, msg string) (string, bool) {
		if code == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="Waystation Lockers", charset="UTF-8"`)
		}
		http.Error(w, msg, code)
		return "", false
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return fail(http.StatusUnauthorized, "authentication required")
	}
	sum := sha256.Sum256([]byte(user + "\x00" + pass))
	key := hex.EncodeToString(sum[:])
	now := time.Now()
	b.dav.mu.Lock()
	if e, hit := b.dav.known[key]; hit && now.Before(e.expiry) {
		b.dav.mu.Unlock()
		return e.userID, true
	}
	if len(b.dav.known) > 1024 {
		for k, e := range b.dav.known {
			if now.After(e.expiry) {
				delete(b.dav.known, k)
			}
		}
	}
	b.dav.mu.Unlock()

	u, err := b.cfg.Accounts.Authenticate(r.Context(), b.clientAddr(r).String(), user, pass)
	switch {
	case err == nil:
	case err == accounts.ErrRateLimited:
		return fail(http.StatusTooManyRequests, "too many attempts")
	default:
		return fail(http.StatusUnauthorized, "invalid credentials")
	}
	b.dav.mu.Lock()
	b.dav.known[key] = davEntry{userID: u.ID, expiry: now.Add(davAuthTTL)}
	b.dav.mu.Unlock()
	return u.ID, true
}

// davFS adapts a user's locker to webdav.FileSystem. The user comes from the
// request context set above, so a path can never leave that user's locker.
type davFS struct{ b *Board }

func (d davFS) locker(ctx context.Context) (*lockers.Locker, error) {
	uid, _ := ctx.Value(davUserKey{}).(string)
	return d.b.cfg.Lockers.Open(uid)
}

func (d davFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	l, err := d.locker(ctx)
	if err != nil {
		return err
	}
	defer l.Close()
	return davErr(l.Mkdir(name, false))
}

func (d davFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	l, err := d.locker(ctx)
	if err != nil {
		return nil, err
	}
	defer l.Close() // the *os.File outlives the Root handle
	f, err := l.OpenFile(name, flag)
	if err != nil {
		return nil, davErr(err)
	}
	df := &davFile{File: f}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0 {
		go d.b.rescanLater(ctx)
		if max := d.b.cfg.MaxUploadBytes; max > 0 {
			df.limit = max
			df.discard = func() {
				if l, err := d.locker(ctx); err == nil {
					l.Remove(name)
					l.Close()
				}
			}
		}
	}
	return df, nil
}

func (d davFS) RemoveAll(ctx context.Context, name string) error {
	l, err := d.locker(ctx)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := l.Remove(name); err != nil && err != lockers.ErrNotFound {
		return err
	}
	return nil
}

func (d davFS) Rename(ctx context.Context, oldName, newName string) error {
	l, err := d.locker(ctx)
	if err != nil {
		return err
	}
	defer l.Close()
	return davErr(l.Rename(oldName, newName))
}

func (d davFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	l, err := d.locker(ctx)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	fi, err := l.Info(name)
	return fi, davErr(err)
}

// davErr translates locker errors into the os errors the webdav package
// understands (it decides 404 vs 403 vs 409 by calling os.IsNotExist and co).
func davErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, lockers.ErrNotFound):
		return os.ErrNotExist
	case errors.Is(err, lockers.ErrExists):
		return os.ErrExist
	case errors.Is(err, lockers.ErrBadPath):
		return os.ErrPermission
	}
	return err
}

// davFile hides Waystation's reserved entries and non-regular files from
// directory listings.
type davFile struct {
	*os.File
	// limit caps the bytes written to this file (0 = unlimited). Exceeding it
	// fails the write and removes the partial file on Close.
	limit   int64
	written int64
	over    bool
	discard func()
}

var errDavTooLarge = errors.New("file exceeds the maximum upload size")

func (f *davFile) Write(p []byte) (int, error) {
	if f.limit > 0 && f.written+int64(len(p)) > f.limit {
		f.over = true
		return 0, errDavTooLarge
	}
	n, err := f.File.Write(p)
	f.written += int64(n)
	return n, err
}

// WriteAt is capped by the end offset it would reach.
func (f *davFile) WriteAt(p []byte, off int64) (int, error) {
	if f.limit > 0 && off+int64(len(p)) > f.limit {
		f.over = true
		return 0, errDavTooLarge
	}
	return f.File.WriteAt(p, off)
}

// ReadFrom keeps io.Copy from bypassing Write through *os.File's own ReadFrom.
func (f *davFile) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{f}, r)
}

func (f *davFile) Close() error {
	err := f.File.Close()
	if f.over && f.discard != nil {
		f.discard()
	}
	return err
}

func (f *davFile) Readdir(count int) ([]fs.FileInfo, error) {
	infos, err := f.File.Readdir(count)
	out := infos[:0]
	for _, fi := range infos {
		if strings.HasPrefix(fi.Name(), ".ws-") || !(fi.IsDir() || fi.Mode().IsRegular()) {
			continue
		}
		out = append(out, fi)
	}
	return out, err
}

// rescanLater refreshes usage shortly after a WebDAV write. Bursts (rclone
// opens many files) collapse into one scan per user.
func (b *Board) rescanLater(ctx context.Context) {
	uid, _ := ctx.Value(davUserKey{}).(string)
	b.lk.mu.Lock()
	if b.lk.pending[uid] {
		b.lk.mu.Unlock()
		return
	}
	b.lk.pending[uid] = true
	b.lk.mu.Unlock()
	select {
	case <-time.After(5 * time.Second):
	case <-b.ctx.Done():
		return
	}
	b.lk.mu.Lock()
	delete(b.lk.pending, uid)
	b.lk.mu.Unlock()
	b.cfg.Lockers.Scan(b.ctx, uid)
}

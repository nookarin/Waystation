package board

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	xslog "golang.org/x/exp/slog"

	"github.com/tus/tusd/v2/pkg/filestore"
	"github.com/tus/tusd/v2/pkg/handler"
	"github.com/tus/tusd/v2/pkg/memorylocker"

	"github.com/nookarin/waystation/internal/lockers"
)

const (
	uploadsAPI = "/api/lockers/uploads"
	// maxSimpleUpload bounds the single-request upload; bigger files use tus.
	maxSimpleUpload = 256 << 20
)

type lockerState struct {
	mu      sync.Mutex
	tus     map[string]*handler.Handler // one tus handler per user, staging inside their locker
	pending map[string]bool             // users with a debounced rescan queued
}

func (b *Board) lockerRoutes(mux *http.ServeMux) {
	b.lk = &lockerState{tus: map[string]*handler.Handler{}, pending: map[string]bool{}}
	mux.HandleFunc("GET /api/lockers/files", b.auth(false, b.lockerList))
	mux.HandleFunc("GET /api/lockers/download", b.auth(false, b.lockerDownload))
	mux.HandleFunc("PUT /api/lockers/files", b.authRaw(b.lockerPut))
	mux.HandleFunc("DELETE /api/lockers/files", b.auth(false, b.lockerDelete))
	mux.HandleFunc("POST /api/lockers/folders", b.auth(false, b.lockerMkdir))
	mux.HandleFunc("POST /api/lockers/move", b.auth(false, b.lockerMove))
	mux.HandleFunc("POST /api/lockers/rescan", b.auth(false, b.lockerRescan))
	// Resumable uploads (tus). Both spellings: tus clients POST to the endpoint as given.
	mux.HandleFunc(uploadsAPI, b.authRaw(b.lockerTus))
	mux.HandleFunc(uploadsAPI+"/{rest...}", b.authRaw(b.lockerTus))
	b.registerDAV(mux)
}

func lockerErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, lockers.ErrBadPath):
		writeErr(w, http.StatusBadRequest, "invalid path")
	case errors.Is(err, lockers.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	case errors.Is(err, lockers.ErrExists):
		writeErr(w, http.StatusConflict, "already exists")
	case errors.Is(err, lockers.ErrIsDir), errors.Is(err, lockers.ErrNotDir):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, lockers.ErrTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, "file too large for a single upload; use resumable upload")
	default:
		writeErr(w, http.StatusInternalServerError, "storage error")
	}
}

// own opens the signed-in user's locker. Lockers are keyed by immutable user
// ID, so a request can only ever reach its own files.
func (b *Board) own(w http.ResponseWriter, a *authCtx) *lockers.Locker {
	l, err := b.cfg.Lockers.Open(a.User.ID)
	if err != nil {
		lockerErr(w, err)
		return nil
	}
	return l
}

func (b *Board) lockerList(w http.ResponseWriter, r *http.Request, a *authCtx) {
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	p := r.URL.Query().Get("path")
	entries, err := l.List(p)
	if err != nil {
		lockerErr(w, err)
		return
	}
	clean, _ := lockers.Clean(p)
	usage, _ := b.cfg.Lockers.Usage(r.Context(), a.User.ID)
	writeJSON(w, http.StatusOK, map[string]any{"path": clean, "entries": entries, "usage": usage})
}

// Downloads are never rendered in the dashboard's origin (LCK-7): always an
// attachment, a generic type, no sniffing, and a CSP that sandboxes the response.
func downloadHeaders(h http.Header, name string) {
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "private, no-store")
}

func (b *Board) lockerDownload(w http.ResponseWriter, r *http.Request, a *authCtx) {
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	f, fi, err := l.OpenRead(r.URL.Query().Get("path"))
	if err != nil {
		lockerErr(w, err)
		return
	}
	defer f.Close()
	downloadHeaders(w.Header(), fi.Name())
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f) // handles Range, so downloads resume
}

func (b *Board) lockerPut(w http.ResponseWriter, r *http.Request, a *authCtx) {
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	body := http.MaxBytesReader(w, r.Body, maxSimpleUpload)
	n, err := l.Write(r.URL.Query().Get("path"), body, maxSimpleUpload)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			err = lockers.ErrTooLarge
		}
		lockerErr(w, err)
		return
	}
	b.rescanAsync(a.User.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"size": n})
}

func (b *Board) lockerDelete(w http.ResponseWriter, r *http.Request, a *authCtx) {
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	if err := l.Remove(r.URL.Query().Get("path")); err != nil {
		lockerErr(w, err)
		return
	}
	b.rescanAsync(a.User.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (b *Board) lockerMkdir(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var in struct {
		Path string `json:"path"`
	}
	if !decode(w, r, &in) {
		return
	}
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	if err := l.Mkdir(in.Path, false); err != nil {
		lockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"path": in.Path})
}

func (b *Board) lockerMove(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var in struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decode(w, r, &in) {
		return
	}
	l := b.own(w, a)
	if l == nil {
		return
	}
	defer l.Close()
	if err := l.Rename(in.From, in.To); err != nil {
		lockerErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// lockerRescan reconciles this user's locker with disk on demand (LCK-13).
func (b *Board) lockerRescan(w http.ResponseWriter, r *http.Request, a *authCtx) {
	u, err := b.cfg.Lockers.Scan(r.Context(), a.User.ID)
	if err != nil {
		lockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (b *Board) rescanAsync(userID string) {
	go func() {
		if _, err := b.cfg.Lockers.Scan(b.ctx, userID); err != nil && b.ctx.Err() == nil {
			b.log.Warn("locker rescan", "err", err)
		}
	}()
}

// ---- resumable uploads (LCK-3) ----

// tusFor returns the signed-in user's tus handler. Uploads are staged inside
// that user's own locker, so one user's upload IDs cannot address another's.
func (b *Board) tusFor(a *authCtx) (*handler.Handler, error) {
	uid := a.User.ID
	b.lk.mu.Lock()
	defer b.lk.mu.Unlock()
	if h, ok := b.lk.tus[uid]; ok {
		return h, nil
	}
	l, err := b.cfg.Lockers.Open(uid)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	dir, err := l.EnsureUploadsDir(b.cfg.Lockers.Dir())
	if err != nil {
		return nil, err
	}
	composer := handler.NewStoreComposer()
	filestore.New(dir).UseIn(composer)
	memorylocker.New().UseIn(composer)
	h, err := handler.NewHandler(handler.Config{
		BasePath:      uploadsAPI + "/",
		StoreComposer: composer,
		MaxSize:       b.cfg.MaxUploadBytes,
		Cors:          &handler.CorsConfig{Disable: true}, // same-origin only
		PreUploadCreateCallback: func(ev handler.HookEvent) (handler.HTTPResponse, handler.FileInfoChanges, error) {
			dest, err := lockers.Clean(ev.Upload.MetaData["path"])
			if err != nil || dest == "/" {
				return handler.HTTPResponse{}, handler.FileInfoChanges{}, handler.NewError("ErrInvalidPath", "metadata \"path\" must be a valid file path", http.StatusBadRequest)
			}
			return handler.HTTPResponse{}, handler.FileInfoChanges{MetaData: handler.MetaData{"path": dest}}, nil
		},
		PreFinishResponseCallback: func(ev handler.HookEvent) (handler.HTTPResponse, error) {
			ul, err := b.cfg.Lockers.Open(uid)
			if err != nil {
				return handler.HTTPResponse{}, handler.NewError("ErrStorage", "storage error", http.StatusInternalServerError)
			}
			defer ul.Close()
			if err := ul.FinishUpload(ev.Upload.ID, ev.Upload.MetaData["path"]); err != nil {
				b.log.Warn("finish upload", "err", err)
				return handler.HTTPResponse{}, handler.NewError("ErrStorage", "could not store the uploaded file", http.StatusConflict)
			}
			b.rescanAsync(uid)
			return handler.HTTPResponse{}, nil
		},
		Logger: xslog.New(xslog.NewTextHandler(io.Discard, nil)), // tusd's request log is noise; we log failures ourselves
	})
	if err != nil {
		return nil, err
	}
	b.lk.tus[uid] = h
	return h, nil
}

func (b *Board) lockerTus(w http.ResponseWriter, r *http.Request, a *authCtx) {
	h, err := b.tusFor(a)
	if err != nil {
		lockerErr(w, err)
		return
	}
	// tusd would otherwise answer with an absolute URL that ignores any
	// reverse-proxy prefix. Rewrite Location to include the prefix the client
	// actually used (RequestURI is the original, unstripped path).
	orig := r.RequestURI
	if u, err := url.ParseRequestURI(orig); err == nil {
		orig = u.Path
	}
	prefix := ""
	if i := strings.Index(orig, uploadsAPI); i > 0 {
		prefix = orig[:i]
	}
	lw := &locationRewriter{ResponseWriter: w, prefix: prefix}
	http.StripPrefix(uploadsAPI, h).ServeHTTP(lw, r)
}

// locationRewriter fixes tusd's Location header for use behind a path prefix.
type locationRewriter struct {
	http.ResponseWriter
	prefix string
}

func (w *locationRewriter) WriteHeader(code int) {
	if loc := w.Header().Get("Location"); loc != "" {
		w.Header().Set("Location", w.prefix+uploadsAPI+"/"+path.Base(loc))
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *locationRewriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

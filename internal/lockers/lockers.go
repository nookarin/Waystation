// Package lockers is Waystation's file storage. Each user has a private root
// directory, /data/lockers/<user-id>/, holding plain files; SQLite keeps only
// metadata (LCK-1). Every operation is confined to that root with os.Root, so
// neither ".." nor a symlink can reach outside it (LCK-6).
package lockers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrBadPath  = errors.New("invalid path")
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrIsDir    = errors.New("is a directory")
	ErrNotDir   = errors.New("not a directory")
	ErrTooLarge = errors.New("file too large")
)

// reservedPrefix marks Waystation's own files (upload temp files, later the
// trash). Users cannot create, read or list names that start with it.
const reservedPrefix = ".ws-"

// tempPrefix names Write's in-flight temp files; Scan deletes the ones a crash
// left behind once they are older than staleTempAge.
const (
	tempPrefix   = reservedPrefix + "up-"
	staleTempAge = time.Hour
)

// Clean turns a client-supplied path into a canonical absolute virtual path
// ("/a/b"). ".." can never climb above "/". Names with control characters,
// backslashes, NUL, invalid UTF-8, over 255 bytes, or the reserved prefix are
// rejected.
func Clean(p string) (string, error) {
	if !utf8.ValidString(p) || strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') {
		return "", ErrBadPath
	}
	p = path.Clean("/" + p)
	if p == "/" {
		return p, nil
	}
	for _, part := range strings.Split(p[1:], "/") {
		if part == "" || part == "." || part == ".." || len(part) > 255 || strings.HasPrefix(part, reservedPrefix) {
			return "", ErrBadPath
		}
		for _, r := range part {
			if r < 0x20 || r == 0x7f {
				return "", ErrBadPath
			}
		}
	}
	return p, nil
}

// rel converts a cleaned virtual path to the form os.Root expects.
func rel(p string) string {
	if p == "/" {
		return "."
	}
	return p[1:]
}

// Entry describes one file or folder.
type Entry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// Service owns the lockers directory and the usage metadata.
type Service struct {
	dir string
	db  *sql.DB
	log *slog.Logger
	now func() time.Time
}

// NewService creates the lockers directory (owner-only) under dataDir.
func NewService(dataDir string, db *sql.DB, log *slog.Logger) (*Service, error) {
	dir := filepath.Join(dataDir, "lockers")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{dir: dir, db: db, log: log, now: time.Now}, nil
}

// Dir is the directory that holds every user's locker.
func (s *Service) Dir() string { return s.dir }

// Locker is one user's confined view of their files.
type Locker struct {
	userID string
	root   *os.Root
}

// Open returns the user's locker, creating its directory on first use. userID
// must be the immutable user ID, never a username.
func (s *Service) Open(userID string) (*Locker, error) {
	if !validID(userID) {
		return nil, ErrBadPath
	}
	userDir := filepath.Join(s.dir, userID)
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(userDir)
	if err != nil {
		return nil, err
	}
	return &Locker{userID: userID, root: r}, nil
}

// Close releases the locker's directory handle.
func (l *Locker) Close() error { return l.root.Close() }

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotFound
	case errors.Is(err, fs.ErrExist):
		return ErrExists
	}
	// os.Root reports an escape attempt with a plain error; treat as a bad path.
	if strings.Contains(err.Error(), "escapes from parent") || strings.Contains(err.Error(), "path escapes") {
		return ErrBadPath
	}
	return err
}

func entry(dir string, fi fs.FileInfo) Entry {
	return Entry{Name: fi.Name(), Path: path.Join(dir, fi.Name()), IsDir: fi.IsDir(), Size: fi.Size(), ModTime: fi.ModTime()}
}

// Stat describes the file or folder at p.
func (l *Locker) Stat(p string) (Entry, error) {
	c, err := Clean(p)
	if err != nil {
		return Entry{}, err
	}
	fi, err := l.root.Stat(rel(c))
	if err != nil {
		return Entry{}, mapErr(err)
	}
	if c == "/" {
		return Entry{Name: "", Path: "/", IsDir: true, ModTime: fi.ModTime()}, nil
	}
	return entry(path.Dir(c), fi), nil
}

// List returns the folder's entries, folders first, then by name.
func (l *Locker) List(p string) ([]Entry, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, err
	}
	f, err := l.root.Open(rel(c))
	if err != nil {
		return nil, mapErr(err)
	}
	defer f.Close()
	infos, err := f.ReadDir(-1)
	if err != nil {
		return nil, ErrNotDir
	}
	out := make([]Entry, 0, len(infos))
	for _, de := range infos {
		if strings.HasPrefix(de.Name(), reservedPrefix) {
			continue
		}
		fi, err := de.Info()
		if err != nil || !(fi.IsDir() || fi.Mode().IsRegular()) {
			continue // vanished, or a symlink/device: not shown
		}
		out = append(out, entry(c, fi))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func orBad(err error) error {
	if err != nil {
		return err
	}
	return ErrBadPath
}

// Mkdir creates a folder (and missing parents when parents is true).
func (l *Locker) Mkdir(p string, parents bool) error {
	c, err := Clean(p)
	if err != nil || c == "/" {
		return orBad(err)
	}
	if parents {
		return mapErr(l.root.MkdirAll(rel(c), 0o700))
	}
	return mapErr(l.root.Mkdir(rel(c), 0o700))
}

// OpenRead opens a regular file for reading.
func (l *Locker) OpenRead(p string) (*os.File, fs.FileInfo, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, nil, err
	}
	f, err := l.root.Open(rel(c))
	if err != nil {
		return nil, nil, mapErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if fi.IsDir() {
		f.Close()
		return nil, nil, ErrIsDir
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, ErrNotFound
	}
	return f, fi, nil
}

// OpenFile is the raw open used by the WebDAV adapter.
func (l *Locker) OpenFile(p string, flag int) (*os.File, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, err
	}
	f, err := l.root.OpenFile(rel(c), flag, 0o600)
	return f, mapErr(err)
}

// Write stores r at p atomically: data goes to a temporary file in the same
// folder and is renamed into place only if the copy completes. The parent
// folder must exist. A limit of 0 means unlimited.
func (l *Locker) Write(p string, r io.Reader, limit int64) (int64, error) {
	c, err := Clean(p)
	if err != nil || c == "/" {
		return 0, orBad(err)
	}
	if fi, err := l.root.Stat(rel(c)); err == nil && fi.IsDir() {
		return 0, ErrIsDir
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return 0, err
	}
	tmp := path.Join(path.Dir(c), tempPrefix+hex.EncodeToString(rnd[:]))
	f, err := l.root.OpenFile(rel(tmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, mapErr(err)
	}
	var src io.Reader = r
	if limit > 0 {
		src = io.LimitReader(r, limit+1)
	}
	n, err := io.Copy(f, src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && limit > 0 && n > limit {
		err = ErrTooLarge
	}
	if err != nil {
		l.root.Remove(rel(tmp))
		return 0, err
	}
	if err := l.root.Rename(rel(tmp), rel(c)); err != nil {
		l.root.Remove(rel(tmp))
		return 0, mapErr(err)
	}
	return n, nil
}

// Rename moves a file or folder. It refuses to overwrite an existing target and
// to move a folder into itself.
func (l *Locker) Rename(from, to string) error {
	f, err := Clean(from)
	if err != nil {
		return err
	}
	t, err := Clean(to)
	if err != nil {
		return err
	}
	if f == "/" || t == "/" {
		return ErrBadPath
	}
	if t == f {
		return nil
	}
	if strings.HasPrefix(t, f+"/") {
		return fmt.Errorf("%w: cannot move a folder into itself", ErrBadPath)
	}
	if _, err := l.root.Lstat(rel(t)); err == nil {
		return ErrExists
	}
	return mapErr(l.root.Rename(rel(f), rel(t)))
}

// Remove deletes a file or folder (recursively). The locker root itself cannot
// be removed.
func (l *Locker) Remove(p string) error {
	c, err := Clean(p)
	if err != nil || c == "/" {
		return orBad(err)
	}
	if _, err := l.root.Lstat(rel(c)); err != nil {
		return mapErr(err)
	}
	return mapErr(l.root.RemoveAll(rel(c)))
}

// ---- LCK-13: reconcile metadata with disk ----

// Usage is what the Station knows about a user's locker.
type Usage struct {
	Bytes     int64     `json:"bytes"`
	Files     int64     `json:"files"`
	Folders   int64     `json:"folders"`
	ScannedAt time.Time `json:"scanned_at"`
}

// Scan walks the user's locker and records its size, treating disk as the
// source of truth: files added or removed outside Waystation are picked up here.
func (s *Service) Scan(ctx context.Context, userID string) (Usage, error) {
	l, err := s.Open(userID)
	if err != nil {
		return Usage{}, err
	}
	defer l.Close()
	var u Usage
	err = fs.WalkDir(l.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return nil // vanished mid-scan; the next scan catches up
		}
		if p == "." {
			return nil
		}
		if strings.HasPrefix(d.Name(), reservedPrefix) {
			if d.IsDir() {
				return fs.SkipDir
			}
			// Write's temp files survive only if the process died mid-copy.
			if d.Type().IsRegular() && strings.HasPrefix(d.Name(), tempPrefix) {
				if fi, err := d.Info(); err == nil && s.now().Sub(fi.ModTime()) > staleTempAge {
					l.root.Remove(p)
				}
			}
			return nil
		}
		switch {
		case d.IsDir():
			u.Folders++
		case d.Type().IsRegular():
			if fi, err := d.Info(); err == nil {
				u.Files++
				u.Bytes += fi.Size()
			}
		}
		return nil
	})
	if err != nil {
		return Usage{}, err
	}
	u.ScannedAt = s.now()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO locker_usage(user_id, bytes, files, folders, scanned_at) VALUES (?,?,?,?,?)
		 ON CONFLICT(user_id) DO UPDATE SET bytes=excluded.bytes, files=excluded.files, folders=excluded.folders, scanned_at=excluded.scanned_at`,
		userID, u.Bytes, u.Files, u.Folders, u.ScannedAt.Unix())
	return u, err
}

// Usage returns the last recorded usage, scanning first if none exists.
func (s *Service) Usage(ctx context.Context, userID string) (Usage, error) {
	var u Usage
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT bytes, files, folders, scanned_at FROM locker_usage WHERE user_id = ?`, userID).
		Scan(&u.Bytes, &u.Files, &u.Folders, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return s.Scan(ctx, userID)
	}
	u.ScannedAt = time.Unix(at, 0)
	return u, err
}

// ScanAll reconciles every user's locker.
func (s *Service) ScanAll(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM users WHERE disabled = 0`)
	if err != nil {
		s.log.Warn("locker scan: list users", "err", err)
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	s.RemoveStaleUploads(7 * 24 * time.Hour)
	for _, id := range ids {
		if _, err := s.Scan(ctx, id); err != nil && ctx.Err() == nil {
			s.log.Warn("locker scan", "user", id, "err", err)
		}
	}
}

// UploadsDir is the hidden folder inside a locker where resumable uploads are
// staged. Finishing an upload renames the staged file into place, so it never
// crosses a filesystem boundary and costs no extra copy.
const UploadsDir = reservedPrefix + "uploads"

// EnsureUploadsDir creates the staging folder and returns its real path.
func (l *Locker) EnsureUploadsDir(base string) (string, error) {
	if err := l.root.MkdirAll(UploadsDir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(base, l.userID, UploadsDir), nil
}

// Info is like Stat but returns the raw fs.FileInfo (for WebDAV).
func (l *Locker) Info(p string) (fs.FileInfo, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, err
	}
	fi, err := l.root.Stat(rel(c))
	return fi, mapErr(err)
}

// FinishUpload moves a staged upload into place at dest (creating parent
// folders) and drops its tus info file. An existing file at dest is replaced.
func (l *Locker) FinishUpload(id, dest string) error {
	c, err := Clean(dest)
	if err != nil || c == "/" {
		return orBad(err)
	}
	if !validID(id) {
		return ErrBadPath
	}
	if fi, err := l.root.Stat(rel(c)); err == nil && fi.IsDir() {
		return ErrIsDir
	}
	if err := l.root.MkdirAll(rel(path.Dir(c)), 0o700); err != nil {
		return mapErr(err)
	}
	if err := l.root.Rename(path.Join(UploadsDir, id), rel(c)); err != nil {
		return mapErr(err)
	}
	l.root.Remove(path.Join(UploadsDir, id+".info"))
	return nil
}

// RemoveStaleUploads deletes staged uploads untouched for longer than maxAge
// (abandoned transfers), for every user.
func (s *Service) RemoveStaleUploads(maxAge time.Duration) {
	users, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	cutoff := s.now().Add(-maxAge)
	for _, u := range users {
		dir := filepath.Join(s.dir, u.Name(), UploadsDir)
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if fi, err := f.Info(); err == nil && fi.ModTime().Before(cutoff) {
				os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
}

// RunScanner reconciles all lockers every interval until ctx ends.
func (s *Service) RunScanner(ctx context.Context, interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			s.ScanAll(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

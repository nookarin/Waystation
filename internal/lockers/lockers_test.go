package lockers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/store"
)

func newTest(t *testing.T) (*Service, *Locker, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s, err := NewService(dir, st.DB, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.Open("user-1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return s, l, dir
}

func TestCleanConfinesAndRejects(t *testing.T) {
	ok := map[string]string{
		"":                 "/",
		"/":                "/",
		"a/b":              "/a/b",
		"/a//b/":           "/a/b",
		"../../etc/passwd": "/etc/passwd", // ".." cannot climb above the root
		"/a/../b":          "/b",
		"héllo/ファイル.txt":   "/héllo/ファイル.txt",
	}
	for in, want := range ok {
		got, err := Clean(in)
		if err != nil || got != want {
			t.Errorf("Clean(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"a\x00b", `a\b`, "a/\x01", "/.ws-up-1", "/a/.ws-x/b", string([]byte{0xff, 0xfe}), strings.Repeat("x", 256)} {
		if _, err := Clean(in); !errors.Is(err, ErrBadPath) {
			t.Errorf("Clean(%q) should be rejected, got %v", in, err)
		}
	}
}

func FuzzClean(f *testing.F) {
	for _, s := range []string{"", "/", "..", "../..", "a/../../b", "//", "a/./b", ".ws-x", "a\x00", `a\..\b`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		c, err := Clean(in)
		if err != nil {
			return
		}
		if !strings.HasPrefix(c, "/") {
			t.Fatalf("not absolute: %q -> %q", in, c)
		}
		if c != "/" {
			for _, part := range strings.Split(c[1:], "/") {
				if part == "" || part == "." || part == ".." || strings.HasPrefix(part, reservedPrefix) {
					t.Fatalf("unsafe component %q in %q (from %q)", part, c, in)
				}
			}
		}
		if again, err := Clean(c); err != nil || again != c {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", in, c, again, err)
		}
	})
}

func TestWriteListReadRenameRemove(t *testing.T) {
	_, l, _ := newTest(t)
	if err := l.Mkdir("/docs", false); err != nil {
		t.Fatal(err)
	}
	if n, err := l.Write("/docs/a.txt", strings.NewReader("hello"), 0); err != nil || n != 5 {
		t.Fatalf("write: %d %v", n, err)
	}
	es, err := l.List("/docs")
	if err != nil || len(es) != 1 || es[0].Name != "a.txt" || es[0].Size != 5 {
		t.Fatalf("list: %+v %v", es, err)
	}
	f, _, err := l.OpenRead("/docs/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "hello" {
		t.Fatalf("read %q", b)
	}
	if err := l.Rename("/docs/a.txt", "/docs/b.txt"); err != nil {
		t.Fatal(err)
	}
	if err := l.Rename("/docs", "/docs/sub"); !errors.Is(err, ErrBadPath) {
		t.Fatalf("move into itself: %v", err)
	}
	l.Write("/other.txt", strings.NewReader("x"), 0)
	if err := l.Rename("/other.txt", "/docs/b.txt"); !errors.Is(err, ErrExists) {
		t.Fatalf("rename must not overwrite: %v", err)
	}
	if err := l.Remove("/docs"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Stat("/docs"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after remove: %v", err)
	}
	if err := l.Remove("/"); err == nil {
		t.Fatal("removing the locker root must fail")
	}
}

func TestWriteIsAtomicAndLimited(t *testing.T) {
	_, l, _ := newTest(t)
	l.Write("/f.bin", strings.NewReader("original"), 0)
	// A failed (over-limit) upload must not clobber the existing file or leave temp files.
	if _, err := l.Write("/f.bin", bytes.NewReader(make([]byte, 100)), 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit: %v", err)
	}
	f, _, _ := l.OpenRead("/f.bin")
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "original" {
		t.Fatalf("existing file was clobbered: %q", b)
	}
	es, _ := l.List("/")
	if len(es) != 1 {
		t.Fatalf("temp file leaked: %+v", es)
	}
	if _, err := l.Write("/nodir/x", strings.NewReader("x"), 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing parent: %v", err)
	}
	l.Mkdir("/d", false)
	if _, err := l.Write("/d", strings.NewReader("x"), 0); !errors.Is(err, ErrIsDir) {
		t.Fatalf("write over folder: %v", err)
	}
}

func TestSymlinkCannotEscapeLocker(t *testing.T) {
	s, l, dir := newTest(t)
	secret := filepath.Join(dir, "secret.txt")
	os.WriteFile(secret, []byte("top secret"), 0o600)
	userDir := filepath.Join(s.Dir(), "user-1")
	if err := os.Symlink(secret, filepath.Join(userDir, "link")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := os.Symlink(dir, filepath.Join(userDir, "dirlink")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if f, _, err := l.OpenRead("/link"); err == nil {
		f.Close()
		t.Fatal("symlink to a file outside the locker must not be readable")
	}
	if _, err := l.List("/dirlink"); err == nil {
		t.Fatal("symlink to a directory outside the locker must not be listable")
	}
	if _, err := l.Write("/dirlink/pwn.txt", strings.NewReader("x"), 0); err == nil {
		t.Fatal("must not write through a symlink")
	}
	if _, err := os.Stat(filepath.Join(dir, "pwn.txt")); err == nil {
		t.Fatal("file created outside the locker")
	}
	es, _ := l.List("/")
	if len(es) != 0 {
		t.Fatalf("symlinks must not be listed: %+v", es)
	}
}

func TestLockersAreIsolatedByUserID(t *testing.T) {
	s, l, _ := newTest(t)
	l.Write("/mine.txt", strings.NewReader("a"), 0)
	other, err := s.Open("user-2")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Stat("/mine.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("user-2 sees user-1's file: %v", err)
	}
	if _, err := other.Stat("/../user-1/mine.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal into another locker: %v", err)
	}
	for _, bad := range []string{"", "../x", "a/b", `a\b`, strings.Repeat("a", 65)} {
		if _, err := s.Open(bad); !errors.Is(err, ErrBadPath) {
			t.Errorf("Open(%q) should be rejected: %v", bad, err)
		}
	}
}

func TestScanReconcilesWithDisk(t *testing.T) {
	s, l, _ := newTest(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO users(id, username, password_hash, role, created_at) VALUES ('user-1','u','x','user',0)`); err != nil {
		t.Fatal(err)
	}
	l.Write("/a.txt", strings.NewReader("12345"), 0)
	l.Mkdir("/d", false)
	u, err := s.Scan(ctx, "user-1")
	if err != nil || u.Bytes != 5 || u.Files != 1 || u.Folders != 1 {
		t.Fatalf("scan: %+v %v", u, err)
	}
	// Files changed outside Waystation (host OS, WebDAV) are picked up; disk wins.
	os.WriteFile(filepath.Join(s.Dir(), "user-1", "d", "b.txt"), []byte("1234567890"), 0o600)
	os.Remove(filepath.Join(s.Dir(), "user-1", "a.txt"))
	u, err = s.Scan(ctx, "user-1")
	if err != nil || u.Bytes != 10 || u.Files != 1 {
		t.Fatalf("rescan: %+v %v", u, err)
	}
	got, err := s.Usage(ctx, "user-1")
	if err != nil || got.Bytes != 10 {
		t.Fatalf("stored usage: %+v %v", got, err)
	}
}

// A crash mid-Write leaves a .ws-up-* temp file; Scan purges old ones, keeps
// young ones, and never counts either as user data.
func TestScanPurgesStaleUploadTempFiles(t *testing.T) {
	s, l, dir := newTest(t)
	if _, err := s.db.Exec(`INSERT INTO users(id, username, password_hash, role, created_at) VALUES ('user-1','u','x','user',0)`); err != nil {
		t.Fatal(err)
	}
	if err := l.Mkdir("/sub", false); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "lockers", "user-1")
	mk := func(rel string, age time.Duration) string {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := time.Now().Add(-age)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldTop := mk(".ws-up-aaaa", 2*time.Hour)
	oldSub := mk("sub/.ws-up-bbbb", 3*time.Hour)
	young := mk("sub/.ws-up-cccc", 5*time.Minute)
	other := mk(".ws-other", 5*time.Hour) // not an upload temp file: left alone
	keep := mk("real.txt", 5*time.Hour)

	u, err := s.Scan(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{oldTop, oldSub} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should have been purged (err %v)", p, err)
		}
	}
	for _, p := range []string{young, other, keep} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s should remain: %v", p, err)
		}
	}
	if u.Files != 1 || u.Bytes != int64(len("partial")) {
		t.Errorf("usage must count only real files: %+v", u)
	}
}

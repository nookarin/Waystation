package store

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenMigratesAndUsesWAL(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var mode string
	st.DB.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var fk int
	st.DB.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	if fk != 1 {
		t.Fatal("foreign keys must be enforced")
	}
	for _, table := range []string{"users", "sessions", "invites", "tickets", "devices", "settings"} {
		var n int
		if err := st.DB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}
}

func TestDatabaseIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	path := filepath.Join(t.TempDir(), "w.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetSetting(context.Background(), "k", "v") // force WAL/SHM files to exist
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			continue // not every file exists at every moment
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v; must not be group/world accessible", filepath.Base(p), fi.Mode().Perm())
		}
	}
}

func TestReopenIsIdempotentAndKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.db")
	st, _ := Open(path)
	st.SetSetting(context.Background(), "k", "v")
	st.Close()
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	if v, _ := st2.GetSetting(context.Background(), "k", "def"); v != "v" {
		t.Fatalf("data lost across reopen: %q", v)
	}
	if v, _ := st2.GetSetting(context.Background(), "missing", "def"); v != "def" {
		t.Fatalf("default not returned: %q", v)
	}
	// no migration was pending, so no backup should have been made
	matches, _ := filepath.Glob(path + ".bak-*")
	if len(matches) != 0 {
		t.Fatalf("unexpected backups: %v", matches)
	}
}

func TestPendingMigrationMakesBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.db")
	st, _ := Open(path)
	st.SetSetting(context.Background(), "precious", "data")
	// Simulate an older install: forget that the latest migration was applied.
	if _, err := st.DB.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
		t.Fatal(err)
	}
	// Undo the latest migration's schema (update this when a newer migration is added).
	if _, err := st.DB.Exec(`DROP TABLE locker_usage`); err != nil {
		t.Fatal(err)
	}
	st.Close()

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen with pending migration: %v", err)
	}
	defer st2.Close()
	matches, _ := filepath.Glob(path + ".bak-*")
	if len(matches) != 1 {
		t.Fatalf("expected exactly one pre-migration backup, got %v", matches)
	}
	if fi, err := os.Stat(matches[0]); err != nil || fi.Size() == 0 {
		t.Fatalf("backup is empty: %v", err)
	}
}

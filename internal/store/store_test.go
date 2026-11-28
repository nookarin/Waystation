package store

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// undoLatestMigration reverts the schema changes of the newest migration (update
// this when a newer one is added), leaving a database that looks one version old.
func undoLatestMigration(t *testing.T, st *Store) {
	t.Helper()
	for _, q := range []string{
		`DROP INDEX devices_user`,
		`DROP INDEX tickets_expires`,
		`ALTER TABLE devices DROP COLUMN key_expires_at`,
	} {
		if _, err := st.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// Existing devices get a full 180-day lifetime counted from the upgrade, so
// upgrading never locks anyone out (even a device enrolled years ago), and
// revoked devices stay untouched.
func TestDeviceExpiryMigrationBackfills(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.db")
	st, _ := Open(path)
	ctx := context.Background()
	if _, err := st.DB.Exec(`INSERT INTO users(id, username, password_hash, role, created_at) VALUES ('u1','alice','x','user',1)`); err != nil {
		t.Fatal(err)
	}
	undoLatestMigration(t, st)
	if _, err := st.DB.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO devices(id, user_id, name, wg_public, sign_public, mesh_ip, created_at, revoked_at) VALUES (?, 'u1', ?, ?, ?, ?, ?, ?)`
	if _, err := st.DB.Exec(ins, "d1", "laptop", "w1", "s1", "10.77.0.2", 1_000_000, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(ins, "d2", "old", "w2", "s2", "10.77.0.3", 1_000_000, 1_000_500); err != nil {
		t.Fatal(err)
	}
	st.Close()

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer st2.Close()
	var live, revoked *int64
	if err := st2.DB.QueryRowContext(ctx, `SELECT key_expires_at FROM devices WHERE id = 'd1'`).Scan(&live); err != nil {
		t.Fatal(err)
	}
	// The device was enrolled in 1970; a backfill counted from enrolment would
	// already be in the past and lock it out on the first start.
	want := time.Now().Add(180 * 24 * time.Hour).Unix()
	if live == nil || *live < want-60 || *live > want+60 {
		t.Fatalf("live device expiry = %v, want about now + 180 days (%d)", live, want)
	}
	if err := st2.DB.QueryRowContext(ctx, `SELECT key_expires_at FROM devices WHERE id = 'd2'`).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked != nil {
		t.Fatalf("revoked device got an expiry: %v", *revoked)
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
	undoLatestMigration(t, st)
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

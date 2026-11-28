-- Lockers keep files on disk (the source of truth). SQLite holds only what the
-- Station has learned about them; the periodic scan rebuilds it (LCK-13).
CREATE TABLE locker_usage (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    bytes      INTEGER NOT NULL DEFAULT 0,
    files      INTEGER NOT NULL DEFAULT 0,
    folders    INTEGER NOT NULL DEFAULT 0,
    scanned_at INTEGER NOT NULL DEFAULT 0
);

-- DEV-5: device keys expire and must be re-authenticated. NULL means the key
-- never expires (an admin switched expiry off for that device).
ALTER TABLE devices ADD COLUMN key_expires_at INTEGER;

-- Devices enrolled before this release get the default lifetime (180 days)
-- counted from their enrollment, so none of them is locked out by the upgrade.
UPDATE devices SET key_expires_at = created_at + 15552000 WHERE revoked_at IS NULL;

-- Listing a user's devices and sweeping expired tickets should not scan the table.
CREATE INDEX devices_user ON devices(user_id);
CREATE INDEX tickets_expires ON tickets(expires_at);

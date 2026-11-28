-- DEV-5: device keys expire and must be re-authenticated. NULL means the key
-- never expires (an admin switched expiry off for that device).
ALTER TABLE devices ADD COLUMN key_expires_at INTEGER;

-- Devices that already exist get a full default lifetime (180 days) counted from
-- this upgrade, not from their enrolment. Counting from enrolment would put the
-- date of any device older than 180 days in the past and lock it out the moment
-- the Station starts. Revoked devices keep NULL.
UPDATE devices
   SET key_expires_at = CAST(strftime('%s', 'now') AS INTEGER) + 15552000
 WHERE revoked_at IS NULL;

-- Listing a user's devices and sweeping expired tickets should not scan the table.
CREATE INDEX devices_user ON devices(user_id);
CREATE INDEX tickets_expires ON tickets(expires_at);

-- Existing challenge rows created before RAND persistence cannot resync.
ALTER TABLE icell_5g_auth ADD COLUMN IF NOT EXISTS rand bytea CHECK(rand IS NULL OR octet_length(rand)=16);
ALTER TABLE icell_5g_auth ADD COLUMN IF NOT EXISTS resync_allowed boolean NOT NULL DEFAULT false;

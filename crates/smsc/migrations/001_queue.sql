CREATE SCHEMA IF NOT EXISTS icell_smsc;
CREATE TABLE IF NOT EXISTS icell_smsc.messages (
 id bigserial PRIMARY KEY,
 account text NOT NULL CHECK(octet_length(account) BETWEEN 1 AND 15),
 client_ref text NOT NULL CHECK(octet_length(client_ref) BETWEEN 1 AND 160),
 source text NOT NULL CHECK(source ~ '^[0-9]{1,20}$'),
 destination text NOT NULL CHECK(destination ~ '^[0-9]{1,20}$'),
 data_coding smallint NOT NULL CHECK(data_coding IN (0,4,8)),
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 254),
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','leased','delivered','failed')),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts smallint NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 lease_token text,
 lease_until timestamptz,
 last_outcome text CHECK(last_outcome IN ('delivered','retry','failed')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(account,client_ref),
 CHECK ((state='leased')=(lease_until IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS icell_smsc_ready ON icell_smsc.messages(state,available_at,id);
CREATE TABLE IF NOT EXISTS icell_smsc.receipts (
 message_id bigint PRIMARY KEY REFERENCES icell_smsc.messages(id),
 final_state text NOT NULL CHECK(final_state IN ('delivered','failed')),
 attempts smallint NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE icell_smsc.messages ADD COLUMN IF NOT EXISTS protocol_context bytea CHECK(protocol_context IS NULL OR octet_length(protocol_context) BETWEEN 1 AND 512);

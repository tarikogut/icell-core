-- All credits and quantities are integer lab units, not money.
-- PostgreSQL bigint alone cannot represent the entire Rust u64 range.
CREATE SCHEMA IF NOT EXISTS icell_charging;
CREATE TABLE IF NOT EXISTS icell_charging.account (
    subscriber text PRIMARY KEY CHECK (octet_length(subscriber) BETWEEN 1 AND 256),
    available numeric(20,0) NOT NULL CHECK (available >= 0),
    reserved numeric(20,0) NOT NULL CHECK (reserved >= 0),
    debited numeric(20,0) NOT NULL CHECK (debited >= 0),
    CHECK (available + reserved + debited <= 18446744073709551615)
);
CREATE TABLE IF NOT EXISTS icell_charging.tariff (
    rating_group bigint PRIMARY KEY CHECK (rating_group BETWEEN 1 AND 4294967295),
    unit smallint NOT NULL CHECK (unit BETWEEN 0 AND 2),
    price numeric(20,0) NOT NULL CHECK (price BETWEEN 1 AND 18446744073709551615)
);
CREATE TABLE IF NOT EXISTS icell_charging.session (
    session_id text PRIMARY KEY CHECK (octet_length(session_id) BETWEEN 1 AND 256),
    subscriber text NOT NULL REFERENCES icell_charging.account,
    rating_group bigint NOT NULL REFERENCES icell_charging.tariff,
    unit smallint NOT NULL CHECK (unit BETWEEN 0 AND 2),
    last_phase smallint NOT NULL CHECK (last_phase BETWEEN 0 AND 3),
    last_number bigint NOT NULL CHECK (last_number BETWEEN 0 AND 4294967295),
    last_used numeric(20,0) NOT NULL CHECK (last_used BETWEEN 0 AND 18446744073709551615),
    last_requested numeric(20,0) NOT NULL CHECK (last_requested BETWEEN 0 AND 18446744073709551615),
    last_granted numeric(20,0) NOT NULL CHECK (last_granted BETWEEN 0 AND 18446744073709551615),
    last_charged numeric(20,0) NOT NULL CHECK (last_charged BETWEEN 0 AND 18446744073709551615),
    last_available numeric(20,0) NOT NULL CHECK (last_available BETWEEN 0 AND 18446744073709551615),
    last_exhausted boolean NOT NULL,
    held_units numeric(20,0) NOT NULL CHECK (held_units BETWEEN 0 AND 18446744073709551615),
    price numeric(20,0) NOT NULL CHECK (price BETWEEN 1 AND 18446744073709551615),
    closed boolean NOT NULL,
    CHECK (last_granted <= last_requested),
    CHECK (last_exhausted = (last_granted < last_requested)),
    CHECK (NOT closed OR held_units = 0),
    CHECK (closed = (last_phase IN (2,3)))
);
-- Audit record for every accepted distinct request, never updated by this API.
CREATE TABLE IF NOT EXISTS icell_charging.journal (
    session_id text NOT NULL REFERENCES icell_charging.session,
    request_number bigint NOT NULL CHECK (request_number BETWEEN 0 AND 4294967295),
    phase smallint NOT NULL CHECK (phase BETWEEN 0 AND 3),
    used numeric(20,0) NOT NULL CHECK (used BETWEEN 0 AND 18446744073709551615),
    requested numeric(20,0) NOT NULL CHECK (requested BETWEEN 0 AND 18446744073709551615),
    granted numeric(20,0) NOT NULL CHECK (granted BETWEEN 0 AND 18446744073709551615),
    charged numeric(20,0) NOT NULL CHECK (charged BETWEEN 0 AND 18446744073709551615),
    available_after numeric(20,0) NOT NULL CHECK (available_after BETWEEN 0 AND 18446744073709551615),
    exhausted boolean NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY(session_id,request_number),
    CHECK (granted <= requested),
    CHECK (exhausted = (granted < requested))
);

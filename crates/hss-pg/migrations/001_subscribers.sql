BEGIN;
CREATE SCHEMA IF NOT EXISTS icell_hss;
CREATE TABLE IF NOT EXISTS icell_hss.subscribers (
    imsi text PRIMARY KEY CHECK (imsi ~ '^(001|999)[0-9]{3,12}$'),
    k bytea NOT NULL CHECK (octet_length(k) = 16),
    opc bytea NOT NULL CHECK (octet_length(opc) = 16),
    next_sqn bigint NOT NULL CHECK (next_sqn BETWEEN 0 AND 281474976710656),
    allowed_plmns text[] NOT NULL CHECK (cardinality(allowed_plmns) BETWEEN 1 AND 32),
    apn text NOT NULL CHECK (length(apn) BETWEEN 1 AND 100),
    ambr_up bigint NOT NULL CHECK (ambr_up > 0),
    ambr_down bigint NOT NULL CHECK (ambr_down > 0),
    ims_private_identity text NOT NULL UNIQUE CHECK (length(ims_private_identity) BETWEEN 3 AND 255),
    ims_public_identity text NOT NULL UNIQUE CHECK (length(ims_public_identity) BETWEEN 7 AND 255),
    ims_enabled boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    serving_mme text,
    scscf text
);
COMMIT;

CREATE TABLE IF NOT EXISTS icell_5g_subscriber (
 imsi text PRIMARY KEY CHECK (imsi ~ '^(001|999)[0-9]{3,12}$'),
 tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 64),
 k bytea NOT NULL CHECK (octet_length(k)=16),
 opc bytea NOT NULL CHECK (octet_length(opc)=16),
 next_sqn bigint NOT NULL CHECK(next_sqn BETWEEN 0 AND 281474976710656),
 serving_networks text[] NOT NULL CHECK(cardinality(serving_networks) BETWEEN 1 AND 32),
 dnn text NOT NULL CHECK(length(dnn) BETWEEN 1 AND 100),
 UNIQUE(imsi,tenant)
);
CREATE TABLE IF NOT EXISTS icell_5g_auth (
 challenge_id bigint PRIMARY KEY CHECK(challenge_id > 0),
 imsi text NOT NULL UNIQUE, tenant text NOT NULL,
 peer text NOT NULL,
 snn text NOT NULL,
 xres bytea NOT NULL CHECK(octet_length(xres)=16),
 kseaf bytea NOT NULL CHECK(octet_length(kseaf)=32),
 expires timestamptz NOT NULL,
 FOREIGN KEY(imsi,tenant) REFERENCES icell_5g_subscriber(imsi,tenant)
);

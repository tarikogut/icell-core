CREATE SCHEMA IF NOT EXISTS icell_mvno;
CREATE TABLE IF NOT EXISTS icell_mvno.operator (
    operator_id text PRIMARY KEY CHECK (operator_id ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    mcc text NOT NULL CHECK (mcc IN ('001','999')),
    mnc text NOT NULL CHECK (mnc ~ '^[0-9]{2,3}$'),
    UNIQUE (mcc,mnc)
);
CREATE TABLE IF NOT EXISTS icell_mvno.tenant (
    tenant_id text PRIMARY KEY CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    host_operator text NOT NULL REFERENCES icell_mvno.operator(operator_id),
    home_mcc text NOT NULL CHECK (home_mcc IN ('001','999')),
    home_mnc text NOT NULL CHECK (home_mnc ~ '^[0-9]{2,3}$'),
    imsi_prefix text NOT NULL CHECK (imsi_prefix ~ '^[0-9]{6,14}$'),
    CHECK (length(imsi_prefix) > length(home_mcc || home_mnc)),
    CHECK (left(imsi_prefix,length(home_mcc || home_mnc)) = home_mcc || home_mnc),
    UNIQUE (tenant_id,imsi_prefix),
    -- Fixed 15-digit lab identities; decimal intervals preserve prefix overlap.
    -- Built-in int8range GiST exclusion works without external extensions.
    imsi_range int8range GENERATED ALWAYS AS
      (int8range((imsi_prefix || repeat('0',15-length(imsi_prefix)))::bigint,
                 (imsi_prefix || repeat('9',15-length(imsi_prefix)))::bigint+1,'[)')) STORED,
    CONSTRAINT distinct_imsi_ranges EXCLUDE USING gist (imsi_range WITH &&)
);
CREATE TABLE IF NOT EXISTS icell_mvno.serving_plmn (
    tenant_id text REFERENCES icell_mvno.tenant(tenant_id),
    mcc text NOT NULL CHECK (mcc IN ('001','999')),
    mnc text NOT NULL CHECK (mnc ~ '^[0-9]{2,3}$'),
    PRIMARY KEY (tenant_id,mcc,mnc)
);
CREATE TABLE IF NOT EXISTS icell_mvno.data_network (
    tenant_id text REFERENCES icell_mvno.tenant(tenant_id),
    dnn text NOT NULL CHECK (length(dnn) BETWEEN 1 AND 63 AND
        dnn ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$'),
    PRIMARY KEY (tenant_id,dnn)
);
CREATE TABLE IF NOT EXISTS icell_mvno.subscriber (
    tenant_id text NOT NULL,
    imsi text NOT NULL CHECK (imsi ~ '^[0-9]{15}$'),
    imsi_prefix text NOT NULL,
    dnn text NOT NULL,
    CHECK (left(imsi,length(imsi_prefix)) = imsi_prefix),
    PRIMARY KEY (tenant_id,imsi),
    UNIQUE (imsi),
    FOREIGN KEY (tenant_id,imsi_prefix) REFERENCES icell_mvno.tenant(tenant_id,imsi_prefix),
    FOREIGN KEY (tenant_id,dnn) REFERENCES icell_mvno.data_network(tenant_id,dnn),
    -- A caller never supplies or selects another tenant's charging identity.
    charging_account text GENERATED ALWAYS AS ('mvno:' || tenant_id || ':' || imsi) STORED UNIQUE
);

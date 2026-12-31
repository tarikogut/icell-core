BEGIN;
CREATE SCHEMA IF NOT EXISTS icell_bss;
CREATE TABLE IF NOT EXISTS icell_bss.party (
 tenant text REFERENCES icell_mvno.tenant(tenant_id), id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('reseller','retail','vendor','wholesale')),
 parent text, label text NOT NULL CHECK(length(label) BETWEEN 1 AND 128),
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,parent) REFERENCES icell_bss.party(tenant,id),
 CHECK(parent IS NULL OR parent<>id)
);
CREATE TABLE IF NOT EXISTS icell_bss.sim (
 tenant text NOT NULL, iccid text NOT NULL CHECK(iccid ~ '^[0-9]{19,20}$'),
 imsi text NOT NULL, msisdn text NOT NULL CHECK(msisdn ~ '^[0-9]{7,15}$'),
 holder text, PRIMARY KEY(tenant,iccid), UNIQUE(iccid), UNIQUE(imsi), UNIQUE(msisdn),
 FOREIGN KEY(tenant,imsi) REFERENCES icell_mvno.subscriber(tenant_id,imsi),
 FOREIGN KEY(tenant,holder) REFERENCES icell_bss.party(tenant,id)
);
CREATE TABLE IF NOT EXISTS icell_bss.service_order (
 tenant text NOT NULL, id text NOT NULL, customer text NOT NULL, sim text NOT NULL,
 operation text NOT NULL CHECK(operation='assign'), state text NOT NULL CHECK(state IN ('pending','completed')),
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,customer) REFERENCES icell_bss.party(tenant,id),
 FOREIGN KEY(tenant,sim) REFERENCES icell_bss.sim(tenant,iccid)
);
CREATE TABLE IF NOT EXISTS icell_bss.rate (
 tenant text NOT NULL, vendor text NOT NULL, service text NOT NULL CHECK(service IN ('voice','sms')),
 prefix text NOT NULL CHECK(prefix ~ '^[0-9]{1,15}$'), version integer NOT NULL CHECK(version>0),
 buy bigint NOT NULL CHECK(buy>=0), sell bigint NOT NULL CHECK(sell>=0),
 currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$'),
 PRIMARY KEY(tenant,vendor,service,prefix,version),
 FOREIGN KEY(tenant,vendor) REFERENCES icell_bss.party(tenant,id)
);
CREATE TABLE IF NOT EXISTS icell_bss.invoice (
 tenant text NOT NULL, id text NOT NULL, customer text NOT NULL, currency text NOT NULL,
 total bigint NOT NULL CHECK(total>=0), items integer NOT NULL CHECK(items>=0),
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,customer) REFERENCES icell_bss.party(tenant,id)
);
CREATE TABLE IF NOT EXISTS icell_bss.cdr (
 tenant text NOT NULL, id text NOT NULL, customer text NOT NULL, vendor text NOT NULL,
 service text NOT NULL CHECK(service IN ('voice','sms')), destination text NOT NULL CHECK(destination ~ '^[0-9]{1,15}$'),
 units bigint NOT NULL CHECK(units>0), currency text NOT NULL,
 rate_prefix text NOT NULL, rate_version integer NOT NULL,
 cost bigint NOT NULL CHECK(cost>=0), charge bigint NOT NULL CHECK(charge>=0),
 invoice text, PRIMARY KEY(tenant,id),
 FOREIGN KEY(tenant,customer) REFERENCES icell_bss.party(tenant,id),
 FOREIGN KEY(tenant,vendor,service,rate_prefix,rate_version) REFERENCES icell_bss.rate(tenant,vendor,service,prefix,version),
 FOREIGN KEY(tenant,invoice) REFERENCES icell_bss.invoice(tenant,id)
);
CREATE TABLE IF NOT EXISTS icell_bss.settlement (
 tenant text NOT NULL, vendor text NOT NULL, cdr text NOT NULL,
 currency text NOT NULL, amount bigint NOT NULL CHECK(amount>=0),
 PRIMARY KEY(tenant,cdr), FOREIGN KEY(tenant,vendor) REFERENCES icell_bss.party(tenant,id),
 FOREIGN KEY(tenant,cdr) REFERENCES icell_bss.cdr(tenant,id)
);
CREATE TABLE IF NOT EXISTS icell_bss.topup (
 tenant text NOT NULL, id text NOT NULL, customer text NOT NULL, iccid text NOT NULL,
 account text NOT NULL REFERENCES icell_charging.account(subscriber),
 amount bigint NOT NULL CHECK(amount>0), available_after numeric(20,0) NOT NULL CHECK(available_after>=0),
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,customer) REFERENCES icell_bss.party(tenant,id),
 FOREIGN KEY(tenant,iccid) REFERENCES icell_bss.sim(tenant,iccid)
);
COMMIT;

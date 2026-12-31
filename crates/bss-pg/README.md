# iCell BSS commercial repository
Rust APIs and versioned PostgreSQL migration for authenticated tenant scope:
operator, reseller and call-center roles; party hierarchy for reseller/retail,
vendor and wholesale; ICCID/IMSI/MSISDN inventory referencing authorized MVNO
subscribers; idempotent SIM assignment orders; immutable versioned longest-prefix
voice/SMS rates (buy/sell in configured integer units); idempotent CDR rating,
vendor cost accrual, invoice aggregation and no double invoicing. Call center
can only read scoped customer inventory, not buy/sell rates or invoices;
reseller scope is limited to its children. All relational references include
tenant; identity and role must come from a trusted authenticated control plane.
This is commercial data, not SIM activation, money collection, external carrier
settlement or live HSS provisioning. Full commercial REST workflow, balances/OCS, external
rating mediation, order fulfillment and actual payment are additional work.

Test: create a fresh Unix-only PostgreSQL database named `icell_bss_test`,
set `ICELL_BSS_TEST_DSN`, run
`cargo test -p icell-bss-pg --test postgres -- --ignored`.
No existing DB is modified by the integration test.

The explicit \`icell-bss-api --bind 127.0.0.1:PORT\` integration service requires \`ICELL_INTEGRATION_TEST=1\`, \`ICELL_BSS_PG_DSN\` (dedicated Unix socket DB) and private absolute \`ICELL_BSS_ACL_FILE\` containing hashed bearer grants (tenant, role, optional reseller, SHA256 digest). The API exposes POST /v1/parties, /v1/sims, /v1/orders, /v1/rates, /v1/cdr, /v1/invoices and GET /v1/inventory/{customer}; request objects reject unknown fields, including tenant overrides. It binds loopback only; distributed TLS/management integration and live commercial provisioning are separate. Actual HTTP+PG acceptance verifies reseller inventory, tenant cross-scope denial, forged tenant rejection, call-center rate denial and valid retail creation.

The assigned SIM maps through the authorized MVNO subscriber to its existing charging account. GET /v1/balance/{customer}/{iccid} returns exact decimal strings for available/reserved/debited synthetic credits. POST /v1/topups accepts operator role only; the tenant-scoped journal ID is idempotent, concurrent debit/topup row updates are atomic and overflow is denied. It does not collect funds or activate a SIM; no real payment is implied.

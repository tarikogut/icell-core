# diameter-cc

Original offline Diameter Credit-Control wire subset for command 272,
application 4. Uses the integration's bounded Diameter base codec. Implements CCR
INITIAL/UPDATE/TERMINATION and CCA frame handling with one subscription,
one rating group, explicit requested/used/granted units of seconds, total
octets or service-specific units, CC request numbers, origins and realm,
Service-Context-Id and Result-Code. Strict profile rejects unimplemented
AVPs even when optional (tariff changes, credit pools or multi-service
semantics must not be silently ignored). No direct EVENT charging, vendor
AVPs, generic error-bit answer processing, multiple rating groups, transport,
peer authentication, or remote operator billing. No vendor-certified
interoperability; a real integration requires a vendor test environment,
service-context and dictionary exchange, and charging policy alignment.
[Reference: RFC 8506](https://www.rfc-editor.org/rfc/rfc8506.html), sections
3, 8, and 9; [RFC 6733](https://www.rfc-editor.org/rfc/rfc6733).

The optional usage pattern is an in-process `adapter::handle` call with
`TrustedContext` supplied by a trusted application, in conjunction with
`icell-charging`. It verifies the exact origin realm/host, service context,
destination, rating group and subscription before mapping to a provisioned
account. The engine handles balances, usage and idempotency. Partial grants
are represented as granted units; exhausted no-grant answers are 4012.
Neither final-unit signaling nor arbitrary 3GPP vendor fields are implemented.
Do not expose this trust interface to a remote peer.

## Tokio loopback integration

`transport::bind_loopback` and `serve_one` are deliberately bounded to a
single loopback peer, an initial CER/CEA capabilities exchange, and up to
32 charging messages with a three-second I/O deadline. Strict frame length
checks precede allocation and a TCP read need not align with a frame. A real
socket integration test exercises fragmented CER, coalesced CCRs, a
retransmitted CCR and termination through the charging adapter. Peer
identity is only compared with trusted synthetic configuration, not
cryptographically authenticated. No daemon is started automatically. This
is not a standards-complete peer state machine, nor a secure deployment
or external peer interoperability test.

The Tokio path calls `adapter::handle_async` against the generic
`icell_charging::CreditBackend` trait. The in-memory adapter remains
available for offline tests; a PostgreSQL-backed implementation of the same
trait can be injected without changing wire handling. Storage unavailability
returns Diameter 5012 (Unable to Comply), never 4012 (Credit Limit Reached),
and grants no service units. An asynchronous real socket test with a failing
backend verifies that boundary. Retrying the same session/request number is
subject to the backend's durable idempotency guarantees.

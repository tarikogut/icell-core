# Roaming policy + N32-c integration

An outgoing single TLS-only N32-c capability exchange uses the exact local
tenant, home/visited PLMN, subscriber direction, service N32, and remote
partner realm authorized by icell-roaming-policy. An independently provisioned
trusted profile maps tenant+local PLMN to a local TLS credential and a
partner realm+remote PLMN to a pinned leaf certificate, reserved FQDN and
loopback address. No request can supply its own endpoint or key. The policy
check occurs before constructing any SEPP endpoint/peer or opening a socket.
The peer certificate must match its provisioned pin and pass normal mutual
TLS validation from icell-sepp.

Tests use two tenant profiles sharing the host PLMN, two partner profiles,
ephemeral CA/leaf credentials and loopback listeners. Unauthorized tenant,
partner and non-N32 service cases are denied before any queued connection.
The allowed route performs genuine TLS 1.3/HTTP2 N32-c capability exchange.
No DNS lookup, carrier traffic, live interconnect, N32-f, PRINS, inter-PLMN
user-plane transport, or subscriber data forwarding. The remote test server
uses the independent SEPP server's pinned peer allow-list, not a fully
integrated inbound roaming-policy listener. The application must authenticate
tenant/subscriber context before invoking Integration::exchange.

## Explicit local profile configuration

Copy profile.example.json and supply separately generated integration DER certificate
files. The local key file must be PKCS#8 DER. Relative paths are resolved
against the profile JSON's directory. Use independently provisioned test CA,
client-auth leaf certificate (tenant FQDN), private key and remote server leaf
pin. Do not commit private keys; the example file contains placeholder paths
only. The policy and profile must agree on tenant, direction, exact PLMN, and
remote realm. No DNS resolution or non-loopback peer is permitted.

From the workspace:
    cargo run -p icell-roaming-n32 -- --check crates/roaming-n32/profile.example.json
    cargo run -p icell-roaming-n32 -- --exchange crates/roaming-n32/profile.example.json

The check command performs no network operation; it validates supplied policy
and profile mapping, file presence/size and loopback constraints, but does not
cryptographically validate certificates or key correspondence. Exchange
performs the actual pinned mutual-TLS capability transaction only against an
already-running trusted N32-c test server on the configured loopback address.

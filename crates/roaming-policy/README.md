# iCell roaming policy

Strict, transport-independent default-deny registry of integration roaming agreements.
Load sample.json with Registry::from_json, then pass an authenticated tenant
context, exact home/visited PLMN, remote realm, service and roamer direction
to authorize. It returns a partner and anchor PLMN decision only, not an
IP address or actual network route. Inbound/outbound describe the subscriber's
travel relative to the local tenant, not packet direction.

MCC and two/three-digit MNC are stored separately. Partners may be assigned
multiple explicitly listed PLMNs; shared host PLMNs across MVNO tenants do not
transfer agreements. Every agreement grants particular services. Duplicate
agreements and unknown tenants/partners/services/mismatched PLMNs fail closed.
Remote realms cannot be selected implicitly; the authenticated partner realm
is mandatory. Local breakout is explicit, and an inter-PLMN S8/N9 user-plane
grant with local breakout is rejected.

DRA integration: before forwarding S6a/Gy/Ro, bind tenant and partner realm to
trusted authenticated connection context, confirm subscriber/home and serving
PLMN through the relevant verified procedure, then check this registry.
SBI/SEPP integration: apply N32 grant before selecting an already authenticated
partner, and enforce its routing profile separately. The returned anchor
PLMN informs subsequent SMF/UPF/SGW/PGW policy; it is not a tunnel endpoint.
N9/S8 forwarding requires separate authenticated topology and tunnel state.
Never infer tenant membership from an IMSI prefix or trust a remote-provided
realm alone.

This is an original integration authorization policy, not a 3GPP protocol stack.
No live roaming, DNS resolution, carrier connection, SEPP/N32 security,
settlement, charging transport, inter-PLMN GTP tunnel or production MVNO
provisioning is implemented. Configuration samples use synthetic PLMNs and
reserved .invalid realms.

Architecture context: TS 23.501 Release 18 §4.2.4 and TS 23.401 Release 18
§4.2.2, describing home-routed and local-breakout roaming.
- https://www.etsi.org/deliver/etsi_TS/123500_123599/123501/18.12.00_60/ts_123501v181200p.pdf
- https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/18.08.00_60/ts_123401v180800p.pdf

# S8 LTE synthetic user-plane laboratory

One home-routed EPS bearer on two real UDP loopback sockets, representing
visited S-GW and home P-GW. `Tunnel::establish` requires an explicit trusted
S8 roaming agreement from the partner registry, EBI 5–15, nonzero directional
TEIDs, distinct TEIDs in this integration profile, S5/S8 SGW-U interface 4 and PGW-U
interface 5, synthetic private UE IPv4 and documentation-network service IP.
The bearer endpoint values must come from trusted control-plane state.

Uplink uses P-GW receive TEID; downlink uses S-GW receive TEID. Validate exact
outer IP/UDP port, GTP-U version/PT/plain G-PDU header and exact length,
receiver TEID, IPv4 v4/IHL=5/total length/header checksum/no fragments,
expected inner source/destination, and active bearer. Unsupported extension
headers including 5G PDU session container/QFI fail closed. MTU <=1500 inner
bytes. Release closes both sockets. Bound receive/send with two-second timeout.
No IP forwarding, TUN, NAT, external socket or actual operator routing; all
inner data remains synthetic and is returned to the caller rather than routed
to the OS. No charging/settlement, GTP-U echo/error messages, IPsec, production
subscriber authentication or multi-bearer/relocation/paging implementation.

References:
- [ETSI TS 129 281 V18.1.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.01.00_60/ts_129281v180100p.pdf)
  GTP-U headers and receiving-end TEID; [TS 129 281 V17.5.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/17.05.00_60/ts_129281v170500p.pdf) S8 scope.
- [ETSI TS 129 274 V8.4.0](https://www.etsi.org/deliver/etsi_TS/129200_129299/129274/08.04.00_60/ts_129274v080400p.pdf)
  F-TEID interface type table.

`Tunnel::establish_from_exchange` consumes the selected GTPv2-C Create Session
request/response profile via the independent `icell-gtpv2c` codec, verifies
accepted correlated control response, EBI/PAA/F-TEID, and checks serving PLMN
and home IMSI/APN consistency against the trusted policy context. A correlated
successful Modify Bearer can replace the SGW receive TEID at the same bound
address; old TEID is immediately denied. Address relocation and sequence wrap
are not modeled. A correlated successful Delete Session releases the sockets.
The caller still validates the actual control-plane peer and tenant out of
band; the packet fields are not authentication or authorization.

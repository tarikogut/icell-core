# N16 laboratory inter-SMF session control

Bounded JSON/H2 subset of TS 29.502 V18.10.0 §5.2.2.7, §5.2.2.8.2,
§5.2.2.9 and §6.1.6.2.9–13. Uses actual resource paths:
POST /nsmf-pdusession/v1/pdu-sessions (201 Location and PduSessionCreatedData),
POST /pdu-sessions/{ref}/modify (204), POST /pdu-sessions/{ref}/release
(bodyless, 204). Supported attributes from the standard include SUPI,
pduSessionId, full DNN, sNssai, vsmfId, servingNetwork, vsmfPduSessionUri,
vcnTunnelInfo, anType, pduSessionType, sscMode, hcnTunnelInfo, sessionAmbr,
qosFlowsSetupList, hSmfInstanceId, ueIpv4Address, and requestIndication.
Tunnel IPv4 addresses and eight hex-digit GTP TEIDs use TunnelInfo.
QoS rule content is supplied by trusted profile and Base64 encoded,
not synthesized by this adapter. No multipart/N1 transfer.

One synthetic pre-provisioned subscriber/session per HomeSmf, matching policy,
tenant, exact home/visited PLMN, partner realm, SUPI, DNN, S-NSSAI, IDs
and approved loopback UPF addresses/TEIDs. Caller supplies verified N9
HomeRouted authorization. A successful Create only allocates control state.
The trusted local caller must confirm the actual exact pre-provisioned UPF
binding by confirm_upfs; only a subsequent exact NW_REQ_PDU_SES_MOD update
activates the integration N9 binding. This state gate is lab-specific and not a
claim that the full standard N16 procedure has been implemented.
The caller can map active_binding fields to N9 SessionSpec; it must
remove forwarding state when Release clears the binding. This component
does not itself program UPF/PFCP state.

The visiting client gates N9 policy before opening a loopback H2 socket.
The HomeSmf endpoint is dedicated to the exact preauthorized test context.
Only loopback h2c is accepted, no production authentication, SEPP forwarding,
live radio/UE, TLS, IPsec, callback requests, generic subscriber discovery,
policy synthesis, real user-plane forwarding, or complete TS29.502 conformance.

Primary source:
https://www.etsi.org/deliver/etsi_ts/129500_129599/129502/18.10.00_60/ts_129502v181000p.pdf

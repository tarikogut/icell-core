# iCell PCF — session management policy control

Original restricted Npcf_SMPolicyControl policy engine and local HTTP/2 server. [3GPP TS 29.512 V16.20.0](https://www.etsi.org/deliver/etsi_ts/129500_129599/129512/16.20.00_60/ts_129512v162000p.pdf), clauses 4.2.2, 4.2.6, 5.3 and 5.6.2; [TS 23.501 V18.5.0](https://www.etsi.org/deliver/etsi_TS/123500_123599/123501/18.05.00_60/ts_123501v180500p.pdf), clause 5.7.4.

POST /npcf-smpolicycontrol/v1/sm-policies creates an SM policy (201 Location); POST /{id}/update supports PLMN_CH and empty refresh (200); POST /{id}/delete accepts an empty delete data body (204). Restricted SmPolicyContextData requires valid synthetic SUPI, IPv4 PDU type, PDU session ID, exact DNN and S-NSSAI, serving PLMN and local notification URI. Trusted internal provisioning supplies the allowed home/visited PLMNs and AMBR. Roaming cap applies; unauthorized PLMN rejected before mutation.

Authorized data default 5QI9; authorized IMS DNN default 5QI5 for signaling. Voice QoS 5QI1 with GBR, ARP and PCC matching trusted media endpoint only via internal AF grant bound to active IMS policy and matching SUPI (not SMF or UE request fields). Voice authorization revoked on disallowed roaming; null PCC rule instructs removal. QFI allocation and enforcement belong to SMF/RAN/UPF, not PCF; no RF claims.

Loopback only HTTP/2 prior knowledge and explicit local SMF bearer secret (not OAuth2); 256 profiles, 256 sessions, 8 KiB bodies and headers, 16 connections/8 streams, deadlines. Caller must provision policy engine and supply local secret, no real subscriber or live network. Run cargo test -p icell-pcf for actual local HTTP/2 lifecycle, authorization, QoS, roam and negative tests.

Not full PCF/PCRF or production: no TLS/OAuth2, NRF, UDR/UDM, real AF N5/Rx/Gx, all triggers, callbacks, persistent policies or carrier integration.

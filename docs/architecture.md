# Architecture and acceptance gates

Original Rust libraries implement bounded protocol interfaces and state machines. Service processes consume them; no dependency imports an NF-specific implementation from another mobile core. Keep subscriber keys, signalling and traffic separate. Labs use synthetic identities and credentials; production deployment is explicitly out of scope.

| Layer | Implemented prototype | Independent acceptance still required |
| --- | --- | --- |
| N1 / NAS | 5G authenticated protected registration, 5GSM IPv4 establishment and encrypted transport, EPS framing, EPS AKA and AES security | Actual UE over N2/S1, timers, retransmission, mobility, identity recovery, capability permutations |
| N2/S1 | Linux SCTP; scoped NG Setup verified with independent UERANSIM; Initial UE and UL/DL NAS APER golden vectors; S1AP setup envelope golden vectors | Full UE-associated NGAP, Initial Context Setup, PDU Session Resource Setup, paging and S1AP |
| UDM/AUSF/UDR | Integration subscriber + AKA lifecycle; PostgreSQL HSS separate from in-memory UDM | Durable database, SUCI protection, resynchronization, full TS 29-series SBI and authorization |
| AMF/MME | In-process 5G registration; synthetic EPS AKA/SMC then trusted-event LTE bearer/radio completion | Actual attach, UE context lifecycle, service request, mobility and EPS/5GS interworking |
| NRF | Loopback HTTP/2 NF discovery and lifecycle | Complete schemas, interoperable client NFs, TLS/auth |
| SMF/UPF | Authenticated synthetic N1 session, IPv4/TEID/QFI allocation, GTP-U packet validation, PFCP header/heartbeat | N11/N4 session establishment, N3 UDP, isolated TUN, real UE packet exchange, policy, charging, QoS and release |
| EPC | EPS attach/security; PostgreSQL HSS EPS and IMS AKA vectors; S6a/Cx wire subsets | Authenticated full HSS Diameter peer lifecycle; S11/S5/S8 GTPv2-C, S-GW/P-GW, PCRF, dedicated bearers |
| Charging | Prepaid OCS PostgreSQL ledger, quota-enforced synthetic packet flow, Gy/Ro Diameter CCR/CCA, Nchf HTTP/2 loopback and shared database proof | Multi-rating-group, real PFCP usage reporting, durable service lifecycle, external peer interoperability, CDR and billing |
| IMS | SIP and Diameter/Cx foundations | P-CSCF discovery, P/I/S-CSCF, IMS-AKA, HSS/UDM adapters, Rx/N5 policy, SIP/SDP/RTP and independent VoLTE/VoNR |
| MVNO / tenant | PostgreSQL host and disjoint IMSI registration, DNN/PLMN scope, tenant-gated HSS/charging | Authenticated API, full BSS hierarchy, production tenant data/transport and provisioning isolation |
| Roaming / interconnect | Explicit partner/service grants, Diameter routed loopback, N32-c mTLS capability negotiation | Real network trust, N32-f/PRINS, S8/N9 PFCP/GTP, roaming attach/PDU and settlement |
| 6G | Roadmap only | Formal applicable specs, isolated experiments and documented conformance |

Specification map: TS 23.501/23.502 (5GS); TS 24.501 (NAS); TS 38.413 (NGAP); TS 29.244 (PFCP); TS 29.281 (GTP-U); TS 23.401 (EPS); TS 24.301 (EPS NAS); TS 36.413 (S1AP); TS 29.272 (S6a); TS 29.274 (GTPv2-C); TS 33.501 and 33.401 (security); RFC 3261 (SIP), RFC 6733 (Diameter). See individual crate READMEs for versioned references and test fixture provenance.

Production acceptance additionally needs independent conformance, fuzzing, security review, performance and capacity, operational controls, resilience, privacy and applicable licensing. No carrier-grade or 6G compliance claim.

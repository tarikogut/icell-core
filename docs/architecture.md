# Architecture and acceptance gates

Rust libraries implement protocol boundaries and pure state machines; separate NF processes consume them. Use owned or bounded state with typed parse errors. Keep subscriber data, charging, and network/user traffic separate. Shared types should not import NF-specific logic. Public service interfaces get explicit schemas and versioning; internal test fixtures are synthetic.

| Phase | Proposed work (not implemented unless marked) | Acceptance gate |
| --- | --- | --- |
| 0 | Plain 5GS NAS header library + CLI (implemented) | Offline unit tests and synthetic CLI examples |
| 1 | TS 24.501 message schemas (Registration Request framing, PLMN, SUCI/GUTI codecs implemented; SIDF/ECIES pending); NGAP generated from specification ASN.1; transport abstraction; bounded NF state | Malformed input tests, spec-derived vectors, independent codec interoperability |
| 2 | AMF initial registration workflow, in-memory UDM/AUSF Milenage/5G-AKA integration (implemented until Security Mode); UDR/NRF/SBI, security model, NAS security and subscriber lifecycle | Test credentials only; independent simulated UE registration, authenticated negative cases |
| 3 | SMF, UPF, PFCP/GTP-U, PCF, QoS and metrics | Independent 5G SA data session, negative scenarios, traffic isolation |
| 4 | LTE plain EMM and MME attach state workflow (implemented on synthetic fixtures); HSS, S/P-GW, PCRF, S1AP, Diameter and GTP-C | Independent LTE attach and data; dedicated bearer and mobility tests |
| 5 | EPS/5GS interworking, IMS integration boundaries, roaming and charging | Independent handover, policy, charging and voice tests with explicit unsupported-feature declarations |
| 6 | Experimental 6G study modules in separate boundary | Research prototype only until applicable frozen specifications and conformance criteria exist |

Architecture/specification map: TS 23.501/23.502 (5GS); TS 24.501 (NAS); TS 38.413 (NGAP); TS 29.244 (PFCP); TS 29.281 (GTP-U); TS 23.401 (EPS); TS 36.413 (S1AP); TS 29.272 (S6a); TS 29.274 (GTPv2-C); TS 33.501 (5GS security). Pin revisions, document interpretation, and add conformance fixtures per implementation phase.

Production acceptance is distinct: independent implementations, protocol conformance, security testing, failover, resource measurement, data protection, operational controls and applicable licensing. Nothing in this repository claims production readiness.

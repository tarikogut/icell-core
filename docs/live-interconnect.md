# Authorized operator interconnect prerequisites

Actual carrier roaming cannot be asserted using two simulated PLMNs. Before
any external link, obtain the authorized partner's test-network details,
not production credentials, and agree a written scope and maintenance window.

- Home/visited MCC/MNC including exact MNC digit count, partner realms and
  NF FQDNs, IMSI test ranges, subscriber provisioning authority, APN/DNN,
  allowed roaming services, home route versus LBO and QoS/charging policy.
- Private/IPX or isolated lab VLAN routes and permitted endpoint IP/ports:
  Diameter S6a/Gy/Ro, S8 GTP-C/GTP-U, N32-c/N32-f, N16 and N9.
- Partner CA/certificate chain, authenticated topology/peer identity,
  trust-anchor ownership, certificate PLMN/SAN requirements, TLS/PRINS
  capability negotiation and application message forwarding policy.
- Dedicated test SIM/eSIM credentials provisioned by authorized owner via
  the secure path, plus independent UE/eNB/gNB or controlled simulator.
- Trace correlation and test criteria: registration, subscriber auth,
  Create Session/PDU, actual packet roundtrip, charging, teardown,
  roaming rejection/recovery and failover; no production or RF outside
  authorized test environment.

Do not put keys/passwords in GitHub, do not scan/dial a carrier or enable
unrestricted RF. The current integration profiles use only synthetic PLMNs,
explicit local endpoints and test data. Replace them with verified partner
settings only after the production transport and operational gates pass.

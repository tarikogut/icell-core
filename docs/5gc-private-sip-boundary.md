# Explicit private 5GC SIP signaling boundary (no RTP)

The independent `icell-upf` already checks each actual incoming N3 GPDU against the installed PFCP PDR, exact gNB source, active association, UE source address, local TEID/QFI and FAR state. It forwards only to the configured raw IPv4 DN-adapter endpoint; downlink is independently correlated to the active PAA and exact RAN F-TEID. Existing echo test and default UPF behavior are unchanged.

For an authorized isolated two-UE IMS signaling test only, `ICELL_5GC_SIP_SIGNALING_TEST=1` selects a strict private UPF packet boundary. The `upf-sip-signaling.json` fixture commits the exact synthetic UE PAA 10.45.0.2/.3, one virtual P-CSCF 10.45.1.1, UPF adapter 127.0.0.4:9890 and independent DN peer 127.0.0.5:9890, existing exact N2/N3/N4 private peers. Startup requires a Linux route-free process namespace and exact profile; unknown opt-in values fail. The UE/IMS adapter must use UDP source and destination port 5060, valid IPv4 header and nonfragmented UDP length and nonzero verified UDP pseudoheader checksum. Unknown PAA, other destination, ICMP, RTP/media port, wrong UDP length/checksum, and wrong direction are rejected before forwarding in this profile. The independent IMS application remains responsible for actual SIP parsing, identity and call authorization. No arbitrary IP forwarding, external route or carrier connection is enabled.

The `config-ims.json` and `smf-ims.json` fixed fixtures explicitly select the authorized IMS DNN; the separately programmed synthetic UE template must select the same DNN. The remote AMF test executable requires exactly two provisioned synthetic subscribers and `ICELL_IMS_PCSCF_IPV4=10.45.1.1` for this opt-in, starts from a route-free namespace, and grants a bounded 45-second active session window for separate signaling drivers before its existing explicit PFCP cleanup. Default Internet echo remains eight seconds. A source-bound SIP UA must use the actual UERANSIM TUN PAA and a private /32 P-CSCF route; direct raw injection, direct loopback IMS access, or control-plane-only simulation does not qualify UE signaling. No SIP UA/IMS/SMSC implementation from a private repo is included in this public Core worktree. Separate authorized IMS/SMSC orchestration, actual UERANSIM TUN call/SMS evidence, and no-RTP driver qualification are tracked independently.

Native UPF tests validate exact packet/scope checks and retain existing independent process regressions. This source boundary alone is not proof of a SIP call or SMS, actual 5G IMS interworking, VoNR media, N6 production routing or carrier acceptance.

## Actual isolated software qualification (2027-01-02)

The exact Core implementation `7c921ba03161d3043d7040667730b51a92430f59` was built offline on ARM64 Linux and run with independent AMF, SMF and UPF processes and two independent UERANSIM 3.4.0 UE instances. Both successfully registered and established their configured PDU sessions. Each real assigned UE TUN interface was placed in a separate network namespace, with its source-bound UDP socket and exact destination route. An external application exercised the permitted SIP signaling lane through the actual UE interfaces, not by raw packet injection.

| Observed Core boundary | Result |
| --- | --- |
| Concurrent registered UEs with active PDU sessions | 2 |
| Independent actual UE TUN interfaces | 2 |
| Correlated N3 uplink packets | 39 |
| Correlated N3 downlink packets | 26 |
| Accepted N4 transactions | 77 |
| Rejected N4 transactions / data packets | 0 / 0 |
| Remaining SMF / PFCP sessions after cleanup | 0 / 0 |

The isolated run exited successfully, with zero RTP packets in the external signaling test. These observations qualify the exact opt-in, two-UE UDP SIP user-plane path and its completed cleanup. They do not constitute production IMS, voice-media, larger-capacity, general N6 forwarding, or operator interoperability qualification. The ordinary Internet echo profile remains unchanged. The public repository intentionally does not contain the external application implementation or its orchestration artifacts.

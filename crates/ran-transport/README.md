# RAN SCTP integration transport

This independent crate provides an actual Linux SCTP transport for local testing, not an NGAP or S1AP application-layer implementation. Both endpoints must use IPv4 loopback. No socket is bound to a public interface, and nothing transmits unless the caller explicitly creates an association.

- One-to-one Linux SCTP sockets, ordered records, stream ID metadata, and network-byte-order PPID (NGAP 60, S1AP 18).
- Conventional ports are exposed as constants, never bound automatically.
- Eight inbound/outbound streams requested at initialization; actual stream count is negotiated by SCTP.
- Timeouts and record limits configurable within conservative bounds.
- Missing end-of-record, wrong PPID, truncation, notification, or absent ancillary metadata closes the logical association. This prototype deliberately rejects partial delivery instead of reassembling it.
- Native macOS builds expose the portable protocol constants; the socket API is Linux-only.
- This is a synchronous single-association API. No multihoming, async multiplexing, association restart handling, application-level setup procedure, or production network deployment is implemented.

## Verified exercises

`cargo test -p ran-transport` on Linux: loopback association, two independent records on a stream, reverse-direction record on a different stream, both NGAP and S1AP PPIDs, wrong PPID rejection, oversized record rejection and refusal to bind non-loopback. Linux tests passed in an ARM64 Docker container with networking disabled. macOS native portable constants test passed.

## Application protocol milestone (not implemented)

An ASN.1 APER codec must use the specification definitions, including extension markers, constraints, open types, information-object sets, and protocol IE criticality. No handcrafted private framing substitutes for this. A suitable candidate is [rasn](https://github.com/librasn/rasn) with [rasn-compiler](https://github.com/librasn/compiler); its documentation explicitly supports APER and describes how open types and information object sets are mapped. This is not yet a validated generation toolchain for these specific modules.

1. Acquire the official versioned 3GPP ASN.1 modules (NGAP and S1AP) and document their source, conditions of use, release and hashes before generating or redistributing bindings. Do not copy another core's implementation.
2. Build generation and independent fixture decoding tests, including open type dispatch by procedure code and IE ID, unknown extensions, criticality, duplicates and mandatory presence.
3. Implement complete NG Setup Request, Response and Failure (setup procedures in TS 38.413). Required information includes Global RAN Node ID, Supported TA List and Default Paging DRX in the request; AMF Name, Served GUAMI List, Relative AMF Capacity and PLMN Support List in the response. Enforce valid PLMN and slice matching.
4. Implement complete S1 Setup Request, Response and Failure (TS 36.413); validate Global eNB ID, Supported TAs, Default Paging DRX and response Served GUMMEIs/Relative MME Capacity.
5. Validate against independently produced APER fixtures, then against an independent RAN simulator (UERANSIM for NGAP, an LTE RAN simulator for S1AP) inside an isolated test network before claiming interoperability.
6. Implement initial UE and NAS transport procedures with proper non-UE/UE stream handling, identifier ownership, error handling and release. This adapter is not connected to an AMF or MME state machine yet.

## Normative reference and toolchain notes

- [IETF RFC 6458, SCTP socket API](https://www.rfc-editor.org/rfc/rfc6458.html): one-to-one sockets, ancillary metadata and record boundaries.
- [Linux SCTP UAPI header](https://github.com/torvalds/linux/blob/master/include/uapi/linux/sctp.h): kernel ABI used here; verified against the installed header in the Linux builder.
- [IANA SCTP Parameters](https://www.iana.org/assignments/sctp-parameters): assigned payload protocol identifiers.
- [3GPP TS 38.412](https://www.3gpp.org/dynareport/38412.htm) and [TS 36.412](https://www.3gpp.org/dynareport/36412.htm): transport for NG signalling and S1 signalling.
- [3GPP TS 38.413](https://www.3gpp.org/dynareport/38413.htm) and [TS 36.413](https://www.3gpp.org/dynareport/36413.htm): NGAP and S1AP. A pinned release and exact official ASN.1 source remain a separate prerequisite.

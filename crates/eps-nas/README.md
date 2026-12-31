# EPS NAS framing

Original implementation from [3GPP TS 24.301 v10.14.0](https://www.etsi.org/deliver/etsi_ts/124300_124399/124301/10.14.00_60/ts_124301v101400p.pdf), §8.2.4 and §9. Plain EMM and mandatory Attach Request layout only. The integration bounds packets at 4096 bytes. EPS identity, capability and ESM content is opaque; optional IEs are not parsed. Security-protected frames are refused. Header extraction is not conformance or identity validation. Raw mobile identities must not be logged.

# icell-aka

Laboratory-only Milenage and 5G-AKA derivation, independent implementation using RustCrypto AES-128, HMAC-SHA-256, SHA-256, subtle constant-time comparison and zeroize. All fixtures are public synthetic data; test values for 5G derivation were independently calculated with Python standard-library HMAC/SHA-256, not published 3GPP 5G vectors.

- [ETSI TS 135 206 V19.0.0 §4.1](https://www.etsi.org/deliver/etsi_ts/135200_135299/135206/19.00.00_60/ts_135206v190000p.pdf): Milenage.
- [ETSI TS 135 208 V18.0.0](https://www.etsi.org/deliver/etsi_ts/135200_135299/135208/18.00.00_60/ts_135208v180000p.pdf): synthetic known-answer test set.
- [ETSI TS 133 501 V16.8.0 Annex A.2, A.4–A.6](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/16.08.00_60/ts_133501v160800p.pdf): 5G AKA key derivation.
- [ETSI TS 133 220 V17.3.0 Annex B](https://www.etsi.org/deliver/etsi_ts/133200_133299/133220/17.03.00_60/ts_133220v170300p.pdf): generic KDF.

Caller supplies K, OPc, RAND, SQN, AMF, and the authorized PLMN serving-network name. No subscriber database, random-number generation, replay protection, SQN management, AUTS verification/resynchronization, subscriber identity deconcealment, SUPI handling, NAS security or complete registration. No production security audit; key erasure is best effort only because compiler/primitive internals and caller copies cannot be assured erased. Never log secret fields. Use only synthetic subscriber credentials in this lab.

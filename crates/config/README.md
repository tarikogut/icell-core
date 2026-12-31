
## Runtime reload policy

`icell-config-reload-check --current /path/current.json --candidate /path/candidate.json` validates both files and the hot-reload policy without mutating either file. Exit 0 emits JSON `{"status":"accepted","configHash":"<SHA-256 of candidate raw bytes>"}`. A nonzero status rejects the candidate. Do not publish a candidate after failed validation.

Only trusted Diameter peer identity fields (`mme_host`, `scscf_host`, `charging_peer_host`, and relay/original host/realm on an already configured relay), and `planned` endpoint metadata (not bound by runtime) may change. Network/PLMN/RAN/subscriber, actual listeners and ports, relay mode/visited PLMN, local server identities and realm, IMS service identity/visited network, charging service context and rating group are immutable during runtime. DB credentials are not in this JSON schema and require restart/explicit secret configuration. Unknown fields and invalid values fail closed. Use atomic file replacement. Raw bytes are hashed, so whitespace-only replacement can update the generation/hash without changing semantics.

`ReloadStore` atomically retains an Arc snapshot of the validated config with initial generation 1. A rejected candidate does not alter active config/hash/generation; identical bytes are a no-op.

# XGuard logical schemas

These JSON Schemas describe the public logical representations used by the current reference specifications. Schema validity is necessary but not sufficient for authorization: it does not establish canonical bytes, trusted semantics, deterministic recompilation, containment, proof authenticity, or execution eligibility.

`authorization-manifest-v0.4.schema.json`, `invariant-ir-v0.4.schema.json`, and `consequence-graph.schema.json` form the versioned logical surface used by the runnable reference outcome kernel. Historical Manifest/IR v0.3 files remain unchanged for the existing Proof v0.2 profile. Graph coverage is authorization-critical: `PARTIAL` or `UNKNOWN` coverage, or any `UNKNOWN_EFFECT`, cannot produce `PASS`.

All examples in these schemas use clearly synthetic sentinel addresses such as `0x1111111111111111111111111111111111111111`. They are test fixtures, not wallet identities.

The schema set is pre-production, unaudited, and not a production verifier.

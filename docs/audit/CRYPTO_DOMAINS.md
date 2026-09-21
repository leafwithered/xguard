# Cryptographic domains

| Domain | Algorithm/encoding | Committed fields | Replay scope/root |
|---|---|---|---|
| Proof/trust attestations | Ed25519 over canonical JSON with explicit EffectBind domain/version | manifest, registry, evidence, effects, decision and issuer metadata | domain/version + trusted issuer set |
| Durable credential | Ed25519 over `EFFECTBIND_DURABLE_CREDENTIAL_V1\n` + canonical JSON | caller, scope, request, all fingerprints, chain/Safe/nonce/tx hash, key/runtime epochs, validity, registration | key metadata and exact binding |
| Safe transaction | Safe EIP-712 style domain/hash | chain, Safe, nonce, target, value, calldata, operation, all gas/refund fields | Safe owners and chain/Safe domain |
| Audit chain | SHA-256 canonical fingerprint | sequence, predecessor and complete event body | local audit genesis/head |

Cross-domain prefixes and schemas are mandatory. Canonical JSON sorts object keys; arrays remain ordered; numeric blockchain values use canonical decimal strings; addresses are canonical lowercase hex. Unicode is not silently normalized, so distinct code-point strings retain distinct identities.

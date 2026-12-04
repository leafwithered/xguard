# Reviewer threat model

Canonical detailed material: [audit threat model](docs/audit/THREAT_MODEL.md), [trust boundaries](docs/audit/TRUST_BOUNDARIES.md), and [known issues](docs/audit/KNOWN_ISSUES.md).

## Assets and adversaries

Protect explicit spending/recipient/allowance authority, exact Safe execution identity, credential freshness/single consumption, and application-role audit integrity. Treat request JSON, calldata, submitted PASS labels, proof artifacts, RPC envelopes, and caller-supplied trust material as hostile.

Attackers may alter transaction fields, replay credentials, submit malformed ABI/JSON, fabricate derived graphs, replace keys, race issuance/revocation, or exploit unsupported semantics. Administrative DB ownership, a fully consistent malicious execution node, trusted issuer compromise, or Safe threshold-owner compromise exceed the guarantees of this controlled reference design.

## Trust boundaries and defenses

| Boundary | Defense and evidence | Residual risk |
|---|---|---|
| Request to semantics | Strict schemas, canonical numeric/address forms, depth bounds; kernel/adapters/security tests | Duplicate JSON keys at HTTP intake are not explicitly rejected; callers must not interpret one wire input differently |
| Evidence to consequences | Code/profile binding, complete coverage, malformed RPC rejection | A consistent malicious node can lie; no consensus verification |
| Proof to authority | Reconstruction plus separately trusted Ed25519 authority/evidence keys | Shared producer/verifier code can share defects |
| Service to database | Scope/node locks, uniqueness, predecessor-checked append, restricted app role | DB owner can rewrite an unanchored chain |
| Issuer to Guard | Only issuer may register; bound Safe, chain, nonce, expiry, epoch, hash | Compromised issuer may register false semantic claims |
| Safe to target | Official native signatures/hash, module-free Call-only policy, exact recovery, terminal status | Owners may deliberately remove Guard; no general semantic post-state invariant |

## Wallet and failure handling

No real wallet material is required for reproduction. Fork fixtures use local funded/impersonated accounts; writes remain local. The service's LocalFileSigner is not wallet custody or HSM isolation, and requires explicit `LOCAL_CONTROLLED_TEST` startup acknowledgement.

Missing/unsupported semantics block. Invalid reconstruction or authentication blocks. Guard rejection rolls back the outer transaction, including nonce/state changes. An inner call failure that Safe accepts is separately finalized as failure. DB revocation and on-chain revocation are not atomic: an existing registered credential can execute in the propagation window.

Simulation can show executability in an observed state without proving intent, authority, future execution, or safety. Risk scores are heuristics. AI advice must never become the sole signing authority.

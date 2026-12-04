# Architecture: bounded authorization, not a safety oracle

## Version boundary

The historical `xguard-ai` competition application decodes proposed transactions, gathers RPC/OKX simulation evidence, compares intent, and presents deterministic policy plus AI advice. Its receipt hash establishes integrity; deployment-key attestation establishes origin relative to a trusted key; neither authorizes execution.

This clean-history repository implements an explicit authorization boundary. Its kernel/reference profiles and later official-Safe service are related layers, not one universal protocol implementation.

```mermaid
flowchart TD
  M[Explicit authorization manifest] --> IR[Deterministic invariant compiler]
  X[Exact proposed EVM execution] --> E[Pinned evidence and code registry]
  E --> G[Rebuilt consequence graph]
  IR --> C[Recomputed containment]
  G --> C
  C -->|PASS and complete coverage| P[Hash-bound proof]
  C -->|VIOLATION or UNDETERMINED| B[Block]
  P --> V[Reconstruct from original inputs]
  V --> T[Separate authority and evidence trust]
  T --> R[Bind exact Safe transaction and nonce]
  R --> S[Trusted issuer registers credential]
  S --> SG[Official Safe Guard admits and finalizes]
```

## Components and dependencies

| Layer | Source and responsibility | Boundary |
|---|---|---|
| Manifest compiler | `reference-kernel/src/compiler.mjs` | Explicit structured authority; no inferred permission from prose |
| Consequence builder | `reference-adapters/src/builder.mjs` | Selected ABI profiles plus complete, identity-bound evidence |
| Containment | `reference-kernel/src/containment.mjs` | Outflow, inflow, allowance, authority, unknown effects; incomplete coverage cannot execute |
| Proof producer/verifier | `reference-proof/src/generator.mjs`, `reference-verifier/src/verifier.mjs` | Rebuild and compare source-derived artifacts; not a ZK proof or consensus proof |
| Authentication | `reference-trust/src/verifier.mjs` | Externally configured authority/issuer keys, validity and domains |
| Offline runtime | `reference-runtime/src/gate.mjs` | Reference `WOULD_EXECUTE`; process-local ledger |
| Real EVM evidence | `reference-evidence/src/official-uniswap-v3.mjs` | Narrow Ethereum classic V3 exact-input profile and pinned identities |
| Official Safe bridge | `official-safe/js/authorization.mjs` | Snapshot counterfactual prediction and exact Safe identity/hash checks |
| Guard | `official-safe/src/EffectBindGuard.sol` | Trusted issuer, module-free Safe, exact hash/nonce/time/epoch, terminal consumption |
| Durable service | `authorization-service/src/service.mjs`, `database.mjs`, `chain.mjs` | Local-controlled HTTP, DB constraints/locking, signing, registration and reconciliation |

Counterfactual prediction temporarily replaces Guard code with `ShadowGuard` only inside a local reverted snapshot. This depends on exclusive coordination and a trusted local execution node. It is not an on-chain proof of future state.

## Decision vocabulary

`PASS` is semantic containment within supported evidence. `VALID` is successful reconstruction. `AUTHENTIC` is signature/trust acceptance. `WOULD_EXECUTE` is a reference disposition. Actual Safe execution requires native owner authorization and Guard admission. None alone establishes overall transaction security.

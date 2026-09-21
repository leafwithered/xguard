# EffectBind successor baseline audit of XGuard

Audit date: 2026-09-21

Repository: `leafwithered/xguard`

Audited revision: `63039730fc9110d86223e697dcc40b9ac408fbc7`

Scope: repository inspection, local execution, verification, security-boundary review, and reuse analysis. No broad rebrand or architectural rewrite was performed.

## 1. Executive Summary

XGuard is a dependency-light reference implementation for semantic authorization artifacts. It is not a hosted product, wallet, simulator, RPC service, or production enforcement deployment. The implemented path is:

`Manifest v0.4 → Invariant IR v0.4 → consequence graph → containment → proof reconstruction → optional signed trust attestations → reference Safe gate`

The strongest implemented capability is deterministic, canonical, fail-closed reconstruction over a deliberately narrow semantic profile. The repository has real code and adversarial regression tests for allowance changes, asset inflow/outflow, authority changes, unknown effects, proof substitution, trust-key substitution, replay identity, Safe nonce/transaction binding, and an experimental Solidity transaction guard.

The weakest area is external reality: the EVM adapter consumes caller-supplied offline observations, the registry contains synthetic/reference bindings, no component queries RPC or simulates bytecode, and the Safe execution path is not a production Safe integration. The Solidity guard is explicitly experimental and trusts a configured runtime authorizer.

Current level: **engineering prototype / pre-production reference material**, not production infrastructure.

## 2. Repository State

| Item | Observed value |
| --- | --- |
| Absolute path | Repository root supplied for this audit (local Windows workspace) |
| Repository | `leafwithered/xguard` |
| Branch at audit completion | `main` |
| HEAD | `63039730fc9110d86223e697dcc40b9ac408fbc7` |
| `origin/main` | `63039730fc9110d86223e697dcc40b9ac408fbc7` |
| Working tree | clean before this report was added; this report is the only audit change |
| Remote | `https://github.com/leafwithered/xguard.git` |
| Visibility | GitHub API reported `private=true`, `visibility=private` |
| Worktrees | one worktree, the repository root |
| Important branches | `main`, plus retained P0-1, P0-2, P0-3, P0-4, and P0-4.1 feature branches |
| Feature history | P0-4.1 is one fast-forward commit on top of `89285291d4ed76e379a1d1ba8df8c0a2070cebb1` |

No old XGuard worktree or second repository was found under the inspected workspace. No frontend, backend, database, Supabase, Docker, CI, or deployment tree exists in this repository.

## 3. Architecture

### Component map

| Component | Status | Evidence |
| --- | --- | --- |
| Manifest normalization and compiler | IMPLEMENTED | `reference-kernel/src/compiler.mjs`; `compileManifest` and `compileAuthorization` |
| Invariant IR | IMPLEMENTED | `schemas/invariant-ir-v0.4.schema.json`, `reference-kernel/src/compiler.mjs` |
| Canonicalization/fingerprints | IMPLEMENTED | `reference-kernel/src/canonicalize.mjs`, `reference-proof/src/fingerprints.mjs` |
| Generic consequence-builder interface | IMPLEMENTED | `reference-kernel/src/builder-interface.mjs`, `CONSEQUENCE_BUILDER_INTERFACE.md` |
| Synthetic consequence builder | IMPLEMENTED, synthetic-only | `reference-kernel/src/synthetic-builder.mjs` |
| Deterministic containment kernel | IMPLEMENTED | `reference-kernel/src/containment.mjs` |
| Reference EVM adapter | PARTIAL / offline reference | `reference-adapters/src/abi.mjs`, `builder.mjs`, `registry.mjs` |
| Proof generator | IMPLEMENTED for v0.3 reference artifacts | `reference-proof/src/generator.mjs` |
| Independent proof verifier | IMPLEMENTED | `reference-verifier/src/verifier.mjs` |
| Signed authorization/evidence attestations | IMPLEMENTED as a Node crypto reference profile | `reference-trust/src/attestations.mjs`, `verifier.mjs` |
| Safe-bound reference gate | IMPLEMENTED, caller-supplied runtime state | `reference-runtime/src/gate.mjs`, `ledger.mjs` |
| Solidity Safe transaction guard | EXPERIMENTAL / compatibility harness | `experimental-safe-guard/src`, `experimental-safe-guard/test` |
| TypeScript client | IMPLEMENTED fixture transport only | `reference-client/src`, `reference-client/examples` |
| HTTP/OpenAPI boundary | DOCS-ONLY contract | `openapi/xguard-authorization.openapi.yaml` |
| Frontend/backend/API service | NOT FOUND | no application server or UI tree |
| Database/Supabase/auth/SIWE | NOT FOUND | no config, migration, or auth implementation |
| RPC/live-chain evidence/simulation | NOT FOUND | adapters explicitly reject this claim |
| CI/deployment/monitoring | NOT FOUND | no `.github`, deployment, or service configuration |

### Actual data flow

1. A caller supplies a structured Manifest, proposed execution, offline evidence, semantic registry, and evaluation context.
2. The kernel validates and canonicalizes the Manifest, then compiles it into ordered Invariant IR.
3. A selected builder produces a Consequence Graph. The synthetic builder accepts only its synthetic profile. The EVM builder decodes a small set of ABI profiles and combines them with caller-supplied observations.
4. The containment kernel evaluates every invariant. Unsupported or incomplete coverage adds `UNDETERMINED`; result ranking makes `VIOLATION` dominate `UNDETERMINED`, which dominates `PASS`.
5. A `PASS` with complete coverage may be wrapped into a reconstructable proof. The verifier independently recompiles the Manifest, rebuilds the graph, recomputes containment and fingerprints, and rejects supplied-artifact substitutions.
6. Separate Ed25519-style Node crypto attestations authenticate the policy authority and evidence issuer against caller-selected trust sets.
7. The Safe reference gate binds a proof to one normalized Safe transaction, chain, nonce, freshness window, runtime trust fingerprint, and in-memory replay ledger. It returns `WOULD_EXECUTE`; it does not send a transaction.
8. The Solidity experiment binds one exact Safe transaction-guard callback to a credential registered by a trusted runtime authorizer. Its harness models callbacks but is not official Safe code.

## 4. Feature Inventory

| Feature | Status | Notes |
| --- | --- | --- |
| `ASSET_OUTFLOW` / `ASSET_INFLOW` | IMPLEMENTED | Graph nodes and containment bounds are deterministic. |
| `ALLOWANCE_CHANGE` | IMPLEMENTED | Includes `FORBID_INCREASE`, `MAX_FINAL_ALLOWANCE`, `MAX_ALLOWANCE_INCREASE`, `REQUIRE_ZERO_POST_ALLOWANCE`. |
| `AUTHORITY_CHANGE` | IMPLEMENTED | Current Manifest compiler supports `FORBID_ALL`; graph support is broader than the current profile. |
| `UNKNOWN_EFFECT` | IMPLEMENTED | Unknown nodes and incomplete coverage propagate `UNDETERMINED` and block execution eligibility. |
| Canonical serialization | IMPLEMENTED | Exact-key validation, canonical JSON ordering, SHA-256 fingerprints. |
| ERC-20 transfer/transferFrom | PARTIAL | Strict static ABI decoding plus offline evidence consistency checks. |
| ERC-20 approve | PARTIAL | Allowance observation required; no live state observation. |
| Permit2 approve | PARTIAL / fail-closed | Decoded, but expiration/nonce dimensions are intentionally unrepresented and remain unknown. |
| Uniswap-style V2/V3 exact-input swaps | PARTIAL | Selected calldata profiles only; not a router implementation or simulator. |
| Multicall / arbitrary nested protocols | NOT FOUND / unsupported | Unsupported nested semantics become unknown. |
| EVM support | PARTIAL | Structured EVM reference profiles; not all-EVM behavior. |
| Solana support | NOT FOUND | No Solana parser or runtime. |
| Receipts | IMPLEMENTED | `generateEvaluationReceipt`; unsigned reference artifact with fingerprints/findings. |
| Proof package | IMPLEMENTED | Reconstructable proof v0.3; only complete PASS is proof-eligible. |
| Offline verifier | IMPLEMENTED | Rebuilds source-derived artifacts and compares canonical values/fingerprints. |
| Trust attestations | IMPLEMENTED reference | Signature verification and trust-set status/validity/profile binding. No production key-management service. |
| On-chain anchoring | NOT FOUND | No anchoring contract, transaction, or RPC flow. |
| Runtime enforcement | PARTIAL | In-memory reference gate plus experimental Safe Guard; no universal non-bypassable surface. |
| Wallet/key custody | NOT FOUND | The repository does not sign or hold user funds. |

## 5. Real End-to-End Flow

The real runnable flow is fixture/offline based. The treasury examples use synthetic chain-196 addresses, registry entries, runtime code hashes, and evidence. The EVM adapter does not execute bytecode or obtain traces; it verifies that supplied observations are structurally and semantically consistent with a selected decoder profile.

For a supported exact-input swap, the adapter checks calldata, registry binding, code hash/adapter/version/coverage metadata, amount-in/out deltas, recipient orientation, and allowance observations. It emits consequence nodes or `UNKNOWN_EFFECT`. The kernel then returns `PASS`, `VIOLATION`, or `UNDETERMINED`.

The proof generator embeds source inputs and derived artifacts. The independent verifier does not trust the generated graph: it recompiles and rebuilds it. The trust gate then authenticates independent authority/evidence signatures. The runtime Safe gate performs exact transaction/nonce/state binding and replay checks, but returns an eligibility decision only.

## 6. Protocol / Chain Support

Verified support is limited to:

- EVM-shaped structured executions and a synthetic chain-196 profile.
- Strict ABI decoding for ERC-20 transfer, transferFrom, approve, selected Permit2 approve, V2 exact-input swaps, and V3 exact-input-single swaps.
- Safe transaction-guard callback signatures in the experimental Solidity component.

There is no verified live-chain support, RPC provider integration, deployed contract binding, Solana support, Universal Router implementation, generalized Multicall decoder, or complete Uniswap implementation. Registry addresses and hashes are explicitly synthetic/reference values.

## 7. Security Model

### What is deterministic

- Input shape and exact-key validation.
- Address, integer, selector, ABI padding, ordering, and version validation.
- Manifest-to-IR compilation.
- Consequence graph canonicalization and fingerprints.
- Containment finding order and fail-closed coverage propagation.
- Proof reconstruction and component fingerprint comparison.
- Trust-set lookup, validity/revocation checks, signature verification, Safe binding, and replay-ledger decisions.

### Real security boundaries

- Unsupported semantic coverage cannot produce executable `PASS`.
- Proof artifacts are not accepted merely because a caller supplied them; the verifier rebuilds them.
- Attestation signatures are bound to canonical bodies and domain strings, and trust entries are checked for issuer/key, validity, revocation, subject/profile scope.
- Runtime Safe checks bind subject, chain, exact call, nonce, transaction fingerprint, proof/trust fingerprints, age, and replay identity.
- The experimental Guard accepts only `CALL`, consumes a single-use credential, rejects reentrancy, and allows only exact zero-address `setGuard` self-recovery without a credential.

### Advisory or bypassable boundaries

- The offline evidence and registry are caller-supplied until an external trusted issuer authenticates them.
- The reference gate is a library decision and in-memory ledger; a caller can bypass it by executing elsewhere.
- The Solidity Guard depends on Safe owner checks and a trusted runtime authorizer. It is not a universal enforcement layer and is not proven against official Safe E2E behavior.
- The reference runtime state and nonce are caller-supplied reference state, not independently observed chain state.

## 8. Proof / Receipt / Verification

Receipts are unsigned evaluation records containing decision, coverage, findings, and source fingerprints. Proofs are canonical, versioned envelopes containing Manifest, execution, evidence, registry, evaluation context, IR, graph, containment, semantic bindings, and execution binding. `verifyAuthorizationProof` independently reconstructs all derived artifacts and returns `VALID`, `INVALID`, or `UNSUPPORTED`.

The authenticated gate requires both an authorization attestation and an evidence attestation in addition to proof reconstruction. Successful output is `WOULD_EXECUTE`, not a broadcast or execution receipt. No on-chain anchor exists.

## 9. Enforcement Reality

| Layer | Classification | Reality |
| --- | --- | --- |
| Kernel verdict | DETERMINISTIC POLICY EVALUATION | Does not execute or stop a transaction. |
| Proof verifier | CRYPTOGRAPHIC/STRUCTURAL RECONSTRUCTION | Detects artifact substitution; does not control a wallet. |
| Trust gate | SIGNED AUTHENTICATION GATE | Requires configured trust sets; still a library boundary. |
| Safe runtime gate | ADVISORY REFERENCE ENFORCEMENT | Exact bindings and process-local replay ledger; caller can avoid the library. |
| Experimental Solidity Guard | NARROW EXECUTION-SURFACE ENFORCEMENT | Applies only when installed on the configured Safe and called through the modeled Guard callbacks; runtime authorizer remains trusted. |

Calling the current repository “non-bypassable execution infrastructure” would be misleading. The only non-advisory surface is the narrow experimental Guard path when an actual compatible Safe invokes it; the repository does not include that Safe deployment or E2E integration.

## 10. Test Results

All results below were freshly executed during this audit.

### Node/TypeScript suites

| Suite | Result |
| --- | ---: |
| Kernel | 85/85 |
| Treasury adapters | 58/58 |
| Treasury mutation | 11/11 |
| Proof | 19/19 |
| Proof mutation | 28/28 |
| Trust | 31/31 |
| Safe runtime | 28/28 |
| Safe mutation | 21/21 |
| Reference client | 6/6 |
| Total retained tests | **287/287** |

Typechecks passed: kernel type boundary and TypeScript reference client. Basic and fail-closed examples passed. Treasury evaluate/prove/verify/gate commands and treasury/authenticated demos exited successfully. `npm run validate` passed JSON parsing, OpenAPI references, schema references, links, publication boundary, privacy, wallet provenance, and secret-shaped scans.

### Solidity

Using Forge 1.7.1 and the manually installed `solc-0.8.24.exe` with `--offline`:

```text
forge build --root experimental-safe-guard --use <pinned local solc-0.8.24 path> --offline  PASS
forge test --root experimental-safe-guard --use <pinned local solc-0.8.24 path> --offline  35/35 PASS
```

The package scripts `safe:guard:test` and `safe:guard:demo` currently omit `--use` and fail in this environment with `can't install missing solc 0.8.24 in offline mode`. This is an invocation/configuration defect, not a Solidity test failure; the exact absolute-path commands pass. No dependency or compiler installation was attempted.

## 11. Broken / Missing Components

- No production service, HTTP server, frontend, wallet connector, SIWE flow, database, Supabase project, Docker stack, CI pipeline, or deployment configuration.
- No RPC state acquisition, EVM simulation, trace engine, bytecode execution, or live evidence collector.
- No complete EVM protocol coverage; unknown selectors, unsupported profiles, Permit2 state dimensions, and unsupported nested calls fail closed.
- No on-chain anchor, production key management, key rotation service, HSM/KMS integration, or operational trust registry.
- No official Safe implementation or Safe v1.5.0 end-to-end test; the harness is explicitly compatibility-only.
- No universal transaction interception; the runtime gate and Guard can be bypassed by choosing another execution path.
- No production semantic post-state guarantee or Atomic Runtime Invariant engine.
- No license file; the repository explicitly says license strategy is under review.
- No lint/format script and no dependency-audit script. A network dependency audit was not run because the repository has no lockfile and the audit scope is offline-only.

## 12. Claims Audit

| Claim family | Classification | Evidence/reality |
| --- | --- | --- |
| “Deterministic PASS / VIOLATION / UNDETERMINED” | VERIFIED TRUE within supported profiles | Kernel implementation and 85 tests. |
| “Proof-carrying authorization” | PARTIALLY TRUE | Reconstructable proof and verifier exist; proof is reference/offline and not itself runtime authority. |
| “Independent verifier” | VERIFIED TRUE for v0.3 artifact model | `reference-verifier/src/verifier.mjs` rebuilds IR, graph, containment, and fingerprints. |
| “Authenticated gate” | VERIFIED TRUE as reference code | Ed25519-style Node crypto signatures and trust-set checks are implemented. |
| “Treasury semantic profiles” | PARTIALLY TRUE | Three narrow profiles plus synthetic/offline evidence; not full protocol execution. |
| “Safe-bound execution gate” | PARTIALLY TRUE | Exact reference gate and experimental Guard exist; no live Safe deployment or official E2E. |
| “Production enforcement” | FALSE / NOT IMPLEMENTED | README explicitly disclaims production Guard, deployment, live RPC, and non-bypassable enterprise enforcement. |
| “AI security oracle” | FALSE / NOT IMPLEMENTED | No AI runtime or model dependency exists; this is deterministic reference code. |
| “Mainnet/X Layer integration” | FALSE / UNVERIFIABLE as live integration | Synthetic chain-196 fixtures and protocol references are not live network evidence. |

## 13. EffectBind Reuse Map

| EffectBind layer | XGuard asset | Reuse decision |
| --- | --- | --- |
| Authority | Manifest v0.4, strict IR compiler, policy validity and subject/chain bounds | KEEP BUT HARDEN |
| Consequences | Consequence Graph schema, builder interface, synthetic builder, EVM profile builder | KEEP BUT HARDEN; replace synthetic/offline evidence path incrementally |
| Containment | Deterministic invariant evaluator, allowance semantics, coverage propagation | KEEP AS-IS conceptually; extend only with new tested semantic profiles |
| Proof | Canonical fingerprints, proof envelope, independent reconstruction | KEEP AS-IS architecture; harden versioning and external trust integration |
| Enforcement | Safe runtime gate, replay ledger, experimental Guard callback model | KEEP AS FOUNDATION; REFACTOR around a real execution surface and official Safe E2E |
| Trust | Authorization/evidence attestations and trust-set validation | KEEP BUT HARDEN for operational key lifecycle and external evidence provenance |
| Client/API | TypeScript fixture transport and OpenAPI | KEEP AS DEVELOPER CONTRACT; REPLACE fixture transport with a real service only when service semantics are specified |
| Marketing/UI assumptions | None present as a substantial implementation | DO NOT ADD during the next correctness phase |

## 14. Keep / Refactor / Replace / Delete

- **Keep:** canonicalization, exact-key validators, Manifest/IR compiler, containment result model, proof verifier, mutation tests, and fail-closed unknown semantics.
- **Keep but harden:** EVM ABI decoders, registry, offline evidence model, trust sets, replay ledger, and Safe binding. They need authenticated real evidence and state observation before production claims.
- **Refactor:** the package Safe Guard scripts so they select a documented local compiler without relying on an implicit Foundry download; preserve portability rather than committing a user-specific absolute path.
- **Replace:** synthetic registry/evidence fixtures with versioned, independently authenticated adapter outputs for one real protocol/chain profile.
- **Replace or isolate:** the process-local replay ledger with an execution-surface-owned nonce/replay mechanism.
- **Do not delete yet:** the experimental Solidity Guard; it is a useful boundary test, but it must remain clearly labeled as non-production.
- **Do not build now:** dashboard, generic risk scores, AI chat, wallet custody, or broad protocol breadth.

## 15. Current Moat Assessment

### Real asset

- A coherent, typed consequence/containment/proof vocabulary.
- Deterministic canonicalization and independent reconstruction across multiple artifact layers.
- A meaningful adversarial regression corpus covering mutations, unknown effects, replay, trust substitution, and Safe-bound fields.

### Early foundation

- Narrow EVM semantic adapters and explicit registry/code-hash binding.
- Proof and attestation domain separation.
- A narrow experimental execution guard model.

### Easy to copy

- Synthetic fixtures, demo CLI, fixture transport, schema examples, and basic ABI decoders.

### No moat yet

- No production protocol corpus, live evidence provenance, operational trust/key history, deployed enforcement network, or independent third-party validation.

## 16. Top Technical Risks

1. Offline evidence can be wrong or stale without an independently trusted evidence pipeline.
2. Narrow adapter coverage can create unknown/blocked outcomes or, if expanded carelessly, semantic omissions.
3. Runtime gate state and replay ledger are caller/process-local rather than execution-surface authoritative.
4. The experimental Guard trusts a runtime authorizer and lacks official Safe E2E compatibility proof.
5. Registry/runtime code-hash provenance is reference-only and not live deployment attested.
6. Canonicalization/version upgrades require strict migration discipline to avoid cross-version acceptance.
7. Key rotation, revocation, custody, and trust-set distribution are not operationalized.
8. No RPC/provider diversity or simulation-vs-execution differential testing exists.
9. No production observability, incident response, or service availability boundary exists.
10. Package Safe Guard scripts can fail offline because compiler selection is implicit.

## 17. Recommended Next Build Phase

The smallest high-leverage next phase is **one real, independently evidenced EVM profile with a real execution-surface integration test**:

1. Fix the Safe Guard package scripts to use a portable, explicitly documented local compiler selection mechanism.
2. Specify one production-target protocol profile and its exact supported semantic surface.
3. Define an authenticated evidence-provider boundary that binds execution calldata, target code identity, block/finality context, and observed effects.
4. Add differential tests between the adapter’s reconstructed effects and a controlled local EVM execution fixture.
5. Preserve the current kernel’s `PASS`/`VIOLATION`/`UNDETERMINED` semantics and require complete coverage for proof eligibility.
6. Run the proof verifier over the real profile and add adversarial mutations for stale evidence, code changes, nested calls, approvals, and replay.
7. Integrate the narrowest real Safe execution surface only after official Safe E2E tests establish callback ordering and nonce/hash behavior.

This phase advances Proof-Carrying Semantic Authorization without adding a dashboard, generic AI oracle, wallet custody, or unsupported protocol breadth.

## 18. Real EVM Evidence V1 — Implementation Follow-up

### BEFORE

The baseline above is preserved as a historical snapshot at commit
`63039730fc9110d86223e697dcc40b9ac408fbc7`. Before this implementation, the working
tree contained this untracked audit only. Retained tests were 287 Node/reference
tests and 35 Solidity Guard tests; evidence was caller-supplied/offline and the
normal Guard package scripts could attempt a compiler download.

### AFTER

The local EVM reference slice now executes real calldata on a disposable Anvil
node and reads pinned pre/post token state, allowance, transaction, receipt,
block context and router/token code. An independent observed-proof entry point
re-reads those observations, reconstructs the graph and containment, compares
the material token effects, verifies external authority/execution/registry pins,
and checks a domain-separated issuer signature. Valid signatures do not bypass
semantic or raw-state verification. Actual successful swaps demonstrate PASS,
over-limit VIOLATION and wrong-recipient VIOLATION; incomplete evidence blocks.

The Safe Guard scripts now resolve existing local Forge/Solc explicitly and pass
`--offline`. No dependency or compiler installation was performed. Existing
baseline behavior remains covered by the retained corpus.

See [Real EVM Evidence V1](REAL_EVM_EVIDENCE_V1.md) for the reproducible commands,
verification boundary, optional fork-context smoke and limitations.

### STILL MISSING

The executed router is the controlled LOCAL_V3_FIXTURE_V1, **not official
Uniswap**. Official router/pool behavior and fork/live swaps remain unverified.
Local RPC re-reading is not consensus authentication or cryptographic state-proof
verification. Trace-wide material-effect coverage, real token edge behavior,
production replay/key operations, and official Safe E2E remain absent. The
repository remains an **Engineering Prototype** with a verified local evidence
bridge, not a production-ready protocol integration. No commit, push, release or
deployment is implied by this follow-up.

## 19. Official Uniswap V3 Fork Differential Acceptance

### BEFORE

Section 18 correctly recorded that `LOCAL_V3_FIXTURE_V1` was not official
Uniswap verification. The repository had no executed protocol-truth acceptance
against deployed Ethereum contracts.

### AFTER

`ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1` now separately binds official
Uniswap source commits and deployed identities, discovers the WETH/USDC pool via
the official Factory, executes real `exactInputSingle` against pinned Ethereum
block 20,000,000 in localhost Anvil, and independently re-reads state and trace.
The positive 0.01 WETH case produced 38.209282 USDC, consumed exact allowance,
matched router return data, yielded differential MATCH and containment PASS, and
produced an independently VALID signed proof. Over-limit and wrong-recipient
successful swaps were VIOLATION; wrong target, impossible minOut, expired
deadline, and evidence/code substitutions failed closed. No Mainnet transaction
was broadcast.

### STILL MISSING

This is one classic SwapRouter, one function shape, one pair, one fee tier, and
one pinned block. It is not broad Uniswap support, arbitrary EVM semantics,
consensus-authenticated evidence, production replay/key lifecycle, a security
audit, or production execution enforcement. The repository advances to a
**Pre-production Reference Implementation for one narrow fork profile**, not a
production-ready system. Official Safe E2E remains the next phase and was not
started here.

## 20. Official Safe v1.5.0 Enforcement Acceptance

### BEFORE

Section 19 established actual classic Uniswap execution/effect reconstruction,
but not native Safe signature, Guard hook, nonce or recovery enforcement. The
experimental Safe harness could not establish official Safe compatibility.

### AFTER

The pinned official v1.5.0 source at
`dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be` now executes through the official
singleton, ProxyFactory and proxy, with 2/2 real local EIP-712 owner signatures.
The module-free Safe deposits WETH and grants exact finite allowance, then installs
EffectBind through owner-approved `setGuard`. Pre-execution snapshot prediction
is explicitly reverted; an independently rebuilt, authenticated PASS proof gates
a bounded issuer-registered credential. Actual Guard admission precedes real
Uniswap execution, and a matching post-hook finalizes the credential.

The accepted transaction spends 0.01 WETH, receives 38.209282 USDC in the same
Safe, consumes allowance to zero and advances Safe nonce 3 to 4. Predicted and
actual material state and compact router-call subtree match. Negative transactions
are blocked before router entry with assets and nonce preserved. Native signatures
cannot replace EffectBind authorization, nor can a credential replace signatures.
Exact owner-approved recovery removes the Guard and leaves the Safe operational.

Final gates: 376 retained unique passing tests, 28 new official-Safe Solidity
tests, and 31 source-integrity/fork acceptance tests: **435 unique passing tests,
zero failures**. Default optional fork skips are not counted as passes; both
official fork suites were separately enabled and executed. Typechecks, reference
examples, repository/schema validation and secret/privacy/wallet checks pass.
No dependency installation, public deployment, Mainnet write or push occurred.

See [Official Safe E2E Enforcement](OFFICIAL_SAFE_E2E_ENFORCEMENT.md) and the
bounded [acceptance record](../official-safe/acceptance.json). Prior audit sections
remain historical rather than being rewritten to imply earlier coverage.

### STILL MISSING

This is a **Pre-production Enforcement Reference Implementation** for one
isolated module-free Safe and one forked Uniswap profile. Guard registration
trusts the runtime authorizer; the full proof is not verified on chain. Upstream
RPC/Anvil trust, concurrent-state/mempool effects, production credential service,
key custody and revocation operations, durable off-chain replay, storage pruning,
Module Guard/general extension compatibility, arbitrary nested execution, broad
protocol support and external security audit remain unresolved. Owners can
deliberately remove enforcement via the documented recovery exception. No
production-ready or universal Safe enforcement claim is justified.

## 21. Durable Authorization Service and Trust Lifecycle V1

### BEFORE

Section 20 proved official Safe/Uniswap enforcement but did not establish a
durable multi-process authorization service, PostgreSQL-backed replay reservations,
operator key lifecycle or persistent execution reconciliation. Its 435 unique
passing tests were rerun as the retained security baseline before this phase.

### AFTER

A versioned loopback HTTP service independently verifies the existing PASS proof,
atomically signs and persists one Safe-bound credential in PostgreSQL 16.15,
and reconciles actual Guard/Safe events. Canonical acceptance survives service
and database restart, registers on a controlled Ethereum fork, executes the real
official Safe v1.5.0 / Uniswap swap, persists FINALIZED_SUCCESS, and survives a
second restart without reopening replay. Existing Guard and verifier semantics
were retained, not replaced by mocks.

Two separate OS service instances share one database. Fifty identical concurrent
requests return one credential; fifty competing idempotency keys create one
credential and 49 deterministic conflicts. Issuer A/1 retires in favor of B/2,
outstanding retiring-key credentials remain verifiable, emergency revocation
blocks dependent trust, and registered revocation is confirmed at the Guard.
Safe owners perform the existing exact recovery/authorizer replacement/reinstall
sequence; runtime epoch 1 -> 2 rejects old A and accepts new B registrations.

SQL constraints and state-machine triggers, explicit READ COMMITTED with ordered
advisory locks, persisted registration uncertainty, durable worker ordering and
append-only hash-chained audit form the service boundary. Crash/failure injection,
stored-proof tampering, schema mismatch, out-of-order/duplicate events, expiry
and local chain rollback are exercised. The latter quarantines a scope rather
than falsely repairing history or releasing its replay reservation.

Final verification: **435 retained + 25 service model/schema + 46 service
PostgreSQL/fork tests = 506 unique reported passing tests, zero final failures**.
Optional skips are not counted as passes; both official fork suites were enabled
and actually executed. Four V1 formats also validate using a real Draft 2020-12
validator, including 201 actual request/credential/key/audit samples. Typechecks,
reference examples and security/repository scans pass. The canonical audit has
192 events and independently verifies its head/history hash.

See [Authorization Service V1](AUTHORIZATION_SERVICE_V1.md),
[Trust and Key Lifecycle](TRUST_KEY_LIFECYCLE_V1.md),
[Durable Replay Model](DURABLE_REPLAY_MODEL.md), and the bounded
[service acceptance record](../authorization-service/acceptance.json).
The new runtime dependency is pinned `pg` 8.16.3. No production credentials,
database volumes or generated test keys are included. No Mainnet writes, real
funds, public deployment or push occurred in this phase.

### STILL MISSING

The maturity ceiling is **Pre-production Authorization Infrastructure**, not
production readiness. Local file signing is not KMS/HSM; runtime registration
still trusts an EVM authorizer. Revocation propagation has a DB/chain gap, and
already executed transactions cannot be undone. Registration uncertainty without
chain evidence stays blocked rather than being automatically retried. An
unanchored audit chain does not defeat a database owner who rewrites all hashes.

Full reorg repair/consensus verification, independent production simulation,
multi-region/failover/backup recovery, production identity/TLS, DoS/rate budgets,
monitoring, incident response and external audit remain absent. Temporary local
snapshot/code overrides require an isolated controlled node; hard termination
inside an override is not covered by the pre-commit crash test. Module Guard,
generalized protocols, production deployment and broader DeFi semantics remain
out of scope. Historical sections above are unchanged.

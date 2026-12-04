# XGuard

## Technical review entry point

This is the **bounded semantic authorization / EffectBind reference implementation**, not the historical XGuard AI competition web application. The reviewed implementation baseline is `9f21c99031a54fea2dfb5218796ae4b59fd5c6cd`. This source-available technical-review snapshot includes reviewer documentation, explicit evaluation terms and reproducible verification; it is not a production deployment or an open-source license grant.

Start with [Reviewer Guide](REVIEWER_GUIDE.md), [Architecture](ARCHITECTURE.md), [Threat Model](THREAT_MODEL.md), [Verification](VERIFICATION.md), [Known Limitations](KNOWN_LIMITATIONS.md), and [Reproduction Guide](REPRODUCTION_GUIDE.md).

Later implementation layers include [real EVM evidence](docs/REAL_EVM_EVIDENCE_V1.md), [official Safe v1.5 enforcement](docs/OFFICIAL_SAFE_E2E_ENFORCEMENT.md), and a [durable local-controlled authorization service](docs/AUTHORIZATION_SERVICE_V1.md). They extend the earlier offline profiles described below. They are not universal EVM support or a production service.

XGuard is semantic authorization and runtime enforcement infrastructure for autonomous finance.

**Authorized outcomes may proceed. Unauthorized or unprovable outcomes are blocked.**

Autonomous systems need a boundary around what they may *cause*, not only which contracts or functions they may call. A contract allowlist, function allowlist, or spend limit can constrain an execution envelope while still missing the combined semantic outcome of nested calls, asset movements, approvals, recipients, and other supported consequences.

> Allowed call != authorized outcome.

XGuard's model is:

1. Define what an autonomous system is allowed to cause.
2. Derive what a proposed execution will cause within a supported semantic profile.
3. Prove whether every supported consequence remains within that authority.
4. Allow only provably authorized executions to proceed.

## Decision model

Authorization evaluation is deterministic for the same complete, normalized artifacts and explicit evaluation inputs:

| Decision | Meaning | Application disposition |
| --- | --- | --- |
| `PASS` | Every supported and evidenced consequence is within the explicit authority boundary. | Eligible for independent verification; not itself an execution instruction. |
| `VIOLATION` | At least one consequence exceeds or contradicts the authority boundary. | Block. |
| `UNDETERMINED` | The system cannot prove containment because semantics, evidence, context, or support is incomplete. | Block. |

After `PASS`, proof reconstruction has its own `VALID`, `INVALID`, or `UNSUPPORTED` result. Authorization and evidence attestations separately return `AUTHENTIC`, `INVALID`, or `UNSUPPORTED`. Only the authenticated enforcement gate may decide whether an eligible execution proceeds.

## What is here

This repository currently focuses on:

- Semantic Authorization
- Authorization Manifest
- Invariant IR
- Proposed Execution
- deterministic `PASS` / `VIOLATION` / `UNDETERMINED`
- Proof-Carrying Authorization
- independent verification boundaries
- developer integration assets: specifications, schemas, OpenAPI, examples, validation, a fixture-based TypeScript client, and a runnable deterministic outcome kernel

Run the [deterministic outcome kernel](reference-kernel/README.md) for Manifest v0.4 → IR v0.4 compilation, standalone Consequence Graph construction, containment, and fail-closed demos. The current runnable verifier accepts Proof v0.3 with Manifest/IR v0.4; the historical Proof v0.2 profile was pinned to Manifest/IR v0.3. Distinguish those versions when reading the [Manifest/IR specification](docs/AUTHORIZATION_MANIFEST_IR_SPECIFICATION.md), [outcome kernel specification](docs/OUTCOME_KERNEL_SPECIFICATION.md), and [Proof-Carrying Authorization specification](docs/PROOF_CARRYING_AUTHORIZATION_SPECIFICATION.md).

The [Treasury Gate reference semantic profiles](reference-adapters/README.md) add selected, dependency-free EVM calldata decoders and code/version-bound offline evidence adapters for ERC-20 transfers and approvals plus V2/V3 exact-input swaps. They are narrow reference adapters, not full-EVM simulation or production chain evidence.

The runnable matrix computes `9500 USDC → observed authorized output` as `PASS`, while `8000 USDC swap + MAX_UINT approval` is a containment `VIOLATION`.

The [reconstructable authorization proof](reference-proof/README.md) completes the reference **Define → Derive → Prove → Verify** path. Proof `VALID` means same-codebase independent reconstruction succeeded; it is not runtime authorization. The separate [reference trust profile](reference-trust/README.md) requires an externally trusted policy authority and an independently configured evidence issuer to authenticate the exact bound artifacts before the 9500 USDC case may reach `WOULD_EXECUTE`. The hidden MAX_UINT approval remains `VIOLATION`, produces no authorization proof, and remains blocked.

The [Safe-bound reference execution gate](reference-runtime/SAFE_RUNTIME_REFERENCE.md) adds a narrow in-memory enforcement example for a single Safe `CALL`. It re-verifies proof and trust inputs, requires exact Safe transaction and nonce bindings, and consumes a process-local replay identity. It neither derives a Safe EIP-712 transaction hash nor signs, broadcasts, or executes transactions.

The demonstrated reference path is **Define → Derive → Prove → Authenticate → Bind to Runtime Transaction → Gate**.

An [experimental local-only Safe transaction guard](experimental-safe-guard/README.md) implements the current transaction-guard callback ABI and binds a trusted runtime-authorizer credential to the exact transaction hash returned by its configured Safe. It includes a narrow owner-signed `setGuard(address(0))` recovery path. The compatibility harness is not official Safe code; there is no live deployment, Module Guard, production readiness, or atomic semantic post-state guarantee.

Run the offline public-artifact checks with:

```text
npm run validate
npm run kernel:typecheck
npm run test:kernel
npm run kernel:demo
npm run test:treasury
npm run treasury:mutation
npm run treasury:demo
npm run test:proof
npm run proof:mutation
npm run test:trust
npm run test:safe-runtime
npm run safe:mutation
npm run safe:demo
npm run safe:guard:test
npm run safe:guard:demo
npm run treasury:proof-demo
npm run treasury:authenticated-demo
```

No dependency installation is required for these validation, kernel-test, and demo commands.

Computed semantic outcomes from the synthetic reference profile are:

```text
PASS         -> ELIGIBLE_FOR_AUTHENTICATED_GATE (COMPLETE coverage)
VIOLATION    -> BLOCK
UNDETERMINED -> BLOCK (non-complete coverage)
```

The historical kernel demo labels semantic PASS as `WOULD_EXECUTE`, but that is not runtime authorization. The authenticated gate requires proof `VALID` plus both trust layers `AUTHENTIC`. The demos derive their decisions rather than reading prepared response fixtures.

## What XGuard is not

XGuard is not:

- a consumer wallet
- a custody provider
- an MPC provider
- a generic transaction risk scorer
- a threat-intelligence database
- an AI trading agent

The offline kernel and fixture client do not sign or broadcast wallet transactions. Later official-Safe/service code submits registration and fixture transactions to configured local Anvil, and LocalFileSigner signs service credentials in explicit controlled-test mode. This is not production wallet custody. No layer infers missing authority from natural language or turns a risk score into authorization.

## Current status and boundaries

**PRE-PRODUCTION REFERENCE / DEVELOPER INTEGRATION MATERIAL**

**NOT AUDITED. NOT PRODUCTION-READY. Do not use with real funds.**

The repository includes specifications, schemas, a deterministic kernel, reference adapters/proofs, a fixture client, local EVM evidence, official Safe integration, and a PostgreSQL-backed local-controlled service. Historical offline layers and later runtime layers have different trust assumptions. It does not provide or claim:

- an Atomic Runtime Invariant Engine
- all-EVM semantic coverage
- universal or production-certified EVM semantic adapters or simulation
- production wallet-native authorization integration or production trust anchors
- production distributed replay guarantees or exactly-once network effects
- mandatory enterprise runtime enforcement
- a production or deployed Safe Transaction Guard or Module Guard
- an atomic semantic post-state guarantee
- production ERC-7579 integration
- production MPC or custody integration
- a hosted authorization service or service-level guarantee

Those items are possible future directions, not current implemented capabilities. The currently documented semantic profile is intentionally narrow; unsupported or insufficiently evidenced consequences must remain `UNDETERMINED` and fail closed.

## Security and license

See [SECURITY.md](SECURITY.md) before evaluating the materials. Dependency and protocol-identifier provenance is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Original XGuard material is available under [technical-review-only terms](LICENSE.review-only.txt): local evaluation and reproduction are permitted, including recruitment review by a commercial organization, but no general commercial exploitation or redistribution permission is granted. **Source-available for review; not an open-source license.** Safe and other third-party components retain their own licenses and notices; see [publication review status](docs/audit/PUBLICATION_REVIEW.md).

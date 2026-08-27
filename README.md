# XGuard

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

After `PASS`, Proof or Attestation verification has its own `VALID`, `INVALID`, or `UNSUPPORTED` result. Only the application's separately defined enforcement gate may decide whether a verified, eligible execution proceeds.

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

Run the [deterministic outcome kernel](reference-kernel/README.md) for Manifest v0.4 → IR v0.4 compilation, standalone Consequence Graph construction, containment, and fail-closed demos. The historical Proof v0.2 profile remains pinned to Manifest/IR v0.3. For those boundaries, read the [v0.3 Manifest/IR specification](docs/AUTHORIZATION_MANIFEST_IR_SPECIFICATION.md), [P0-1 outcome kernel specification](docs/OUTCOME_KERNEL_SPECIFICATION.md), and [Proof-Carrying Authorization specification](docs/PROOF_CARRYING_AUTHORIZATION_SPECIFICATION.md).

The [Treasury Gate reference semantic profiles](reference-adapters/README.md) add selected, dependency-free EVM calldata decoders and code/version-bound offline evidence adapters for ERC-20 transfers and approvals plus V2/V3 exact-input swaps. They are narrow reference adapters, not full-EVM simulation or production chain evidence.

The runnable matrix computes `9500 USDC → observed authorized output` as `PASS`, while `8000 USDC swap + MAX_UINT approval` is a containment `VIOLATION`.

The [reconstructable authorization proof](reference-proof/README.md) completes the reference **Define → Derive → Prove → Verify** path: the authorized 9500 USDC case produces a hash-bound package, independently reconstructs to `VALID`, and reaches `WOULD_EXECUTE`; the hidden MAX_UINT approval remains `VIOLATION`, produces no authorization proof, and remains blocked.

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
npm run treasury:proof-demo
```

No dependency installation is required for these validation, kernel-test, and demo commands.

Computed demo outcomes from the synthetic reference profile are:

```text
PASS         -> WOULD_EXECUTE (COMPLETE coverage)
VIOLATION    -> BLOCK
UNDETERMINED -> BLOCK (non-complete coverage)
```

The demo derives these decisions by compiling the Manifest, building the canonical Consequence Graph, and evaluating containment; they are not prepared response fixtures.

## What XGuard is not

XGuard is not:

- a consumer wallet
- a custody provider
- an MPC provider
- a generic transaction risk scorer
- a threat-intelligence database
- an AI trading agent

XGuard does not sign or broadcast transactions, hold keys or funds, infer missing authority from natural language, or turn a risk score into authorization.

## Current status and boundaries

**PRE-PRODUCTION REFERENCE / DEVELOPER INTEGRATION MATERIAL**

**NOT AUDITED. NOT PRODUCTION-READY. Do not use with real funds.**

The repository provides public specifications, logical schemas, a synthetic deterministic consequence builder, a runnable containment kernel, example response fixtures, a proposed OpenAPI contract, offline consistency checks, and a non-production fixture client. It does not provide or claim:

- an Atomic Runtime Invariant Engine
- all-EVM semantic coverage
- production EVM semantic adapters or simulation
- proof generation or independent proof verification for Manifest/IR v0.4
- mandatory enterprise runtime enforcement
- production ERC-7579 integration
- production MPC or custody integration
- a hosted authorization service or service-level guarantee

Those items are possible future directions, not current implemented capabilities. The currently documented semantic profile is intentionally narrow; unsupported or insufficiently evidenced consequences must remain `UNDETERMINED` and fail closed.

## Security and license

See [SECURITY.md](SECURITY.md) before evaluating the materials. Dependency and protocol-identifier provenance is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

No license is granted by the absence of a license file. **License strategy is under review before public release.**

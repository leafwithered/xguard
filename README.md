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
- developer integration assets: specifications, schemas, OpenAPI, examples, validation, and a fixture-based TypeScript reference client

Start with the [15-minute integration quickstart](docs/INTEGRATION_QUICKSTART.md). For the protocol boundary, read the [Authorization Manifest and Invariant IR specification](docs/AUTHORIZATION_MANIFEST_IR_SPECIFICATION.md) and [Proof-Carrying Authorization specification](docs/PROOF_CARRYING_AUTHORIZATION_SPECIFICATION.md). The machine-readable interface is in [OpenAPI](openapi/xguard-authorization.openapi.yaml).

Run the offline public-artifact checks with:

```text
npm run validate
```

No dependency installation is required for that validation command.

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

The repository provides public specifications, logical schemas, example response fixtures, a proposed OpenAPI contract, offline consistency checks, and a non-production fixture client. It does not provide or claim:

- an Atomic Runtime Invariant Engine
- all-EVM semantic coverage
- mandatory enterprise runtime enforcement
- production ERC-7579 integration
- production MPC or custody integration
- a hosted authorization service or service-level guarantee

Those items are possible future directions, not current implemented capabilities. The currently documented semantic profile is intentionally narrow; unsupported or insufficiently evidenced consequences must remain `UNDETERMINED` and fail closed.

## Security and license

See [SECURITY.md](SECURITY.md) before evaluating the materials. Dependency and protocol-identifier provenance is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

No license is granted by the absence of a license file. **License strategy is under review before public release.**

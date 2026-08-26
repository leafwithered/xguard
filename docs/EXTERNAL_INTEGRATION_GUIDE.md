# External integration guide

> **PRE-PRODUCTION EVALUATION GUIDE — SYNTHETIC DATA ONLY — NOT AUDITED — NOT PRODUCTION READY**

This guide helps wallet, smart-account, custody, policy, and infrastructure teams evaluate XGuard's public semantic-authorization boundary. It does not authorize deployment, production use, signing, broadcasting, or real-asset testing.

## 1. Evaluation surface

The current public repository contains narrative specifications, logical JSON Schemas, an OpenAPI 3.1 contract in JSON-compatible YAML, indexed synthetic response examples, an offline validator, a fixture-based TypeScript reference client, and a runnable synthetic deterministic outcome kernel.

It does not contain a hosted authorization service, production verifier, runtime credential issuer, chain adapter implementation, transaction executor, custody connector, or key-management system.

## 2. Define authority before execution

Capture semantic authority independently of the proposed execution. The Manifest should state the outcomes an autonomous system may cause: subject, chain, action, root and nested targets, recipients, asset outflows, approvals, operators, validity, constraints, and unknown-effect policy.

Do not derive the authority boundary from the transaction being evaluated, a contract or function allowlist alone, a model-generated plan, a simulation or risk score, a previously supplied IR or graph, or package-embedded trust roots. Omitted authority must remain unavailable, not inferred.

## 3. Supply exact evaluation inputs

Bind the complete Proposed Execution, explicit Evaluation Context, and independently selected trusted semantic registry to the request. Pin the interface and semantic profile. The current public reference contract describes `ERC20_TRANSFER_EXACT_V01`; it does not imply broader EVM coverage.

For the same complete normalized inputs, a conforming implementation should deterministically produce `PASS`, `VIOLATION`, or `UNDETERMINED`. Both non-PASS results block.

## 4. Verify independently

Proof-Carrying Authorization is designed so a verifier can reconstruct a bounded decision from versioned artifacts and its own trust inputs. A package must not nominate its own registry, issuer, key set, environment, or time as trusted.

Keep structural validation, deterministic recompilation, semantic derivation, containment recomputation, Proof or Attestation verification, and application-specific enforcement as separate gates.

`VALID` is bounded eligibility evidence for the exact artifact. It is not a global safety claim and does not guarantee inclusion, successful execution, finality, or absence of unrelated risk.

## 5. Handle failure without ambiguity

Transport errors, timeouts, malformed data, missing context, unknown versions, unsupported semantics, and invalid trust bindings must not become `PASS` or `VALID`.

Preserve machine-readable decision, status, reason code, component, and path values. UI labels such as “approved” or “safe” should not collapse authorization and verification into one ambiguous state.

## 6. Evaluate the public materials

Run the repository validator:

```text
npm run validate
```

Inspect the [response examples](../examples/index.json) and exercise the [reference client](../reference-client/README.md) only with synthetic data. The client transport reads fixed local responses; it is deliberately incapable of contacting a service or executing a transaction.

Run `npm run kernel:typecheck`, `npm run test:kernel`, and `npm run kernel:demo` to exercise Manifest v0.4 compilation, Consequence Graph v0.1 construction, allowance and authority semantics, containment findings, and fail-closed coverage propagation. The synthetic builder does not decode EVM calldata or establish production semantic coverage.

An evaluation report should record interface and protocol versions, semantic coverage, authority and trust-input provenance, fail-closed behavior, unsupported cases, and the distinction between these reference materials and any evaluator-built implementation.

## 7. Production gap

Before any production use, an implementer would need independently reviewed semantic adapters, cryptographic verification, runtime binding and replay controls, operational key governance, observability, incident handling, deployment hardening, dependency review, and a completed security audit. None of those is implied by this repository.

## 8. Public references

- [Integration quickstart](INTEGRATION_QUICKSTART.md)
- [API and reference client specification](API_SDK_SPECIFICATION.md)
- [Authorization Manifest and Invariant IR specification](AUTHORIZATION_MANIFEST_IR_SPECIFICATION.md)
- [Proof-Carrying Authorization specification](PROOF_CARRYING_AUTHORIZATION_SPECIFICATION.md)
- [OpenAPI contract](../openapi/xguard-authorization.openapi.yaml)
- [Logical schemas](../schemas/README.md)
- [Runnable outcome kernel](../reference-kernel/README.md)
- [Outcome kernel specification](OUTCOME_KERNEL_SPECIFICATION.md)

Semantic-adapter registries, benchmark datasets, runtime credentials, target registries, attestations beyond the documented interface, and production-readiness evidence are future or review-gated subjects, not current public implementation claims.

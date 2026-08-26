# Consequence Builder Interface v0.1

This public reference interface separates protocol-level containment from protocol-specific semantic derivation.

A conforming builder exposes:

- `interfaceVersion`: `xguard-consequence-builder-v0.1`;
- a stable `builderId` and semantic `builderVersion`;
- `supports(proposedExecution)`, which reports whether the complete execution/profile is supported; and
- `build(proposedExecution, stateContext)`, which deterministically returns `xguard-consequence-graph-v0.1` or throws before authorization evaluation.

The returned graph must include every supported consequence, explicit provenance, state-binding references, and an explicit coverage status. A builder must never omit an unsupported call or effect. It emits `UNKNOWN_EFFECT`, marks coverage `PARTIAL` or `UNKNOWN`, and supplies a stable reason instead. Only `COMPLETE` coverage can pass containment.

For identical normalized execution, state, registry, profile, and builder version inputs, a conforming builder must return canonically identical graph bytes. Provider observations may be carried as evidence, but they must not be upgraded to exact certainty.

Node order is the declared semantic operation order; set-valued fields and state bindings use code-unit semantic-key ordering. The included `SYNTHETIC_REFERENCE_EFFECT_PROFILE_V01` builder is deterministic test infrastructure. It does not decode EVM calldata, contact a network, represent a real EVM profile, or claim production semantic coverage.

Containment assumes a trusted, explicitly versioned builder identity, then independently enforces the public Graph's strict structural and cross-field contract before evaluation. A malformed builder result is rejected as `STRUCTURALLY_INVALID`; a well-formed result with incomplete semantics is `UNDETERMINED`. This boundary is not cryptographic verification and does not claim resistance to a malicious builder that emits structurally valid false observations.

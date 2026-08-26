# XGuard deterministic outcome kernel

This directory contains the runnable, non-production P0-1 reference path:

1. normalize and deterministically compile an Authorization Manifest to Invariant IR;
2. build a standalone Consequence Graph through the public builder interface;
3. evaluate containment as `PASS`, `VIOLATION`, or `UNDETERMINED`;
4. block both non-PASS outcomes; and
5. generate canonical JSON and SHA-256 fingerprints for reproducible inputs and results.

Run:

```bash
npm run test:kernel
npm run kernel:typecheck
npm run kernel:demo
```

The public module exports `compileAuthorization`, `buildConsequences`, `evaluateContainment`, and the convenience `evaluateAuthorization` composition. The synthetic builder is deliberately state-explicit and network-free. It proves kernel behavior, deterministic ordering, allowance semantics, authority changes, unknown-effect handling, and fail-closed coverage propagation. It is not an EVM decoder, simulator, proof generator, wallet integration, or production authorization service.

Malformed IR or Graph protocol objects are rejected before containment with `STRUCTURALLY_INVALID`. This differs from `UNDETERMINED`, which describes a structurally valid object whose semantic containment is not completely provable. The kernel structurally checks versioned builder output but does not independently reconstruct semantics or provide malicious-builder resistance.

See [Consequence Builder Interface](CONSEQUENCE_BUILDER_INTERFACE.md) and the standalone [Consequence Graph schema](../schemas/consequence-graph.schema.json).

# Reconstructable authorization proof v0.3

XGuard's reference P0-3 path demonstrates **Define → Derive → Prove → Verify**. A proof generator evaluates source inputs through the public compiler, selected reference semantic adapters, and containment kernel. It emits an authorization proof only for `PASS` with `COMPLETE` coverage. The verifier accepts a JSON-round-tripped package, rebuilds every derived artifact from source inputs, compares every supplied artifact and domain-separated component digest, validates time and execution bindings, and then returns `VALID`, `INVALID`, or `UNSUPPORTED`.

This is a **hash-bound reconstructable authorization evidence package**. It is not a SNARK, zero-knowledge proof, Ethereum state/storage proof, TEE attestation, formal proof of arbitrary EVM behavior, live-chain state verification, signature, or atomic runtime guarantee. The verifier is an independent orchestration path in the same codebase, not a second implementation.

## Proof versus receipt

| Containment | Evaluation receipt | Authorization proof | Gate |
| --- | --- | --- | --- |
| `PASS` + `COMPLETE` | Optional/yes | Yes | `VALID` requires separate authorization and evidence authentication before `WOULD_EXECUTE` |
| `VIOLATION` | Yes | No (`NOT_ELIGIBLE`) | `BLOCK` |
| `UNDETERMINED` | Yes | No (`NOT_ELIGIBLE`) | `BLOCK` |

The runtime proof gate never accepts an Evaluation Receipt. A supplied `PASS`, IR, graph, containment result, or fingerprint is never trusted: it must match reconstruction from the package's Manifest, exact proposed execution, offline reference evidence, registry snapshot, and evaluation context. Reconstruction `VALID` alone is not runtime authorization; the authenticated gate also requires externally trusted authorization and evidence attestations.

## Binding and replay boundary

Proof-layer digests add artifact-type domain separation while preserving historical P0-1/P0-2 fingerprints. The final digest hashes the canonical proof body and is then placed in the envelope, avoiding self-reference. The execution binding includes full ordered execution identity, authorizing account, generic sequence identifier, evidence and registry digests, evaluation time, and authorization validity.

The generic sequence identifier is identity binding only. This module does not consume an authoritative nonce and cannot enforce single use. Replay prevention becomes enforceable only in a runtime that owns nonce/consumption state. No authoritative block is invented: the block binding is explicitly `ABSENT` with `REFERENCE_OFFLINE_EVIDENCE` provenance.

## Commands

```text
npm run test:proof
npm run proof:mutation
npm run treasury:proof-demo
npm run treasury:evaluate
npm run treasury:prove
npm run treasury:verify
npm run treasury:gate
```

The Treasury demo computes the proof and verification result; it does not read a prepared `VALID` response.

# XGuard executable outcome kernel specification

> **PRE-PRODUCTION SYNTHETIC REFERENCE — NOT AUDITED — DO NOT USE WITH REAL FUNDS**

## 1. Version boundary

The P0-1 kernel uses these protocol identities:

- Authorization Manifest `xguard-authorization-manifest-v0.4`;
- Invariant IR `xguard-invariant-ir-v0.4`;
- Consequence Graph `xguard-consequence-graph-v0.1`;
- builder interface `xguard-consequence-builder-v0.1`; and
- reference containment result `xguard-containment-result-v0.4`.

Manifest/IR v0.3 remain unchanged because the existing Proof v0.2 profile is pinned to them. The P0-1 result is not a Proof v0.2 package and must not be relabeled as one.

## 2. Deterministic compilation

The compiler rejects unknown fields, normalizes nonzero EVM addresses to lowercase, validates canonical uint strings, sorts set-valued fields by documented semantic keys, rejects normalized duplicates, and assigns contiguous `inv-NNN` identifiers after ordering.

Manifest v0.4 adds `authorityChangePolicy` with the v0.1 mode `FORBID_ALL` and four owner/token/spender-scoped `allowanceChangePolicy` rules:

- `FORBID_INCREASE`;
- `MAX_FINAL_ALLOWANCE`;
- `MAX_ALLOWANCE_INCREASE`; and
- `REQUIRE_ZERO_POST_ALLOWANCE`.

All allowance invariants are owner-, token-, and spender-qualified. A zero-post requirement is `UNDETERMINED` if the graph does not carry an applicable observed final allowance.

## 3. Consequence construction

The standalone graph carries execution identity fields, builder identity, semantic profile, coverage, state-binding references, deterministic nodes, evidence, and provenance. P0-1 supports:

- `ASSET_OUTFLOW`;
- `ASSET_INFLOW`;
- `ALLOWANCE_CHANGE`;
- `AUTHORITY_CHANGE`; and
- `UNKNOWN_EFFECT`.

The public builder contract is `buildConsequences(proposedExecution, stateContext)`. Unsupported effects become explicit `UNKNOWN_EFFECT` nodes with `PARTIAL` or `UNKNOWN` coverage. Silent omission is non-conforming, and only `COMPLETE` coverage can pass.

The included builder accepts synthetic inputs only. It does not decode calldata, execute an EVM, access RPC, or infer authoritative chain state.

Allowance and authority changes require an explicit state-binding reference. An unbound stateful consequence becomes `UNKNOWN_EFFECT`, marks graph coverage non-complete, and prevents `PASS`. Each compiled invariant declares `NONE`, `PRE_STATE`, `POST_STATE`, or `PRE_AND_POST_STATE` as its state requirement.

The reference profile is exactly `SYNTHETIC_REFERENCE_EFFECT_PROFILE_V01`. Input operation order is its declared semantic order and determines effect node order and IDs; set-valued collections use deterministic code-unit ordering. This profile is not a real EVM semantic profile.

## 4. Containment and precedence

The kernel emits one finding per compiled invariant plus a coverage finding when required. Overall decision precedence is:

```text
VIOLATION > UNDETERMINED > PASS
```

A definite observed violation remains `VIOLATION` even when other semantics are incomplete. In the absence of a definite violation, unknown effects, missing required state, unsupported invariants, or incomplete semantic coverage produce `UNDETERMINED`. Only complete `PASS` returns an executable application-gate boolean.

## 5. Canonicalization

Canonical JSON recursively sorts object keys, preserves array order, rejects non-JSON values, rejects unsafe or non-integral numbers, rejects negative zero, and rejects unpaired Unicode surrogates. Protocol quantities remain decimal strings. Fingerprints are lowercase SHA-256 over UTF-8 canonical JSON.

## 6. Runnable verification

Run:

```text
npm run test:kernel
npm run kernel:typecheck
npm run kernel:demo
npm run validate
```

The demo must emit one `PASS`, one `VIOLATION`, and one `UNDETERMINED`. Both non-PASS outcomes must report `BLOCK`.

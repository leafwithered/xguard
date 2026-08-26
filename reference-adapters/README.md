# Treasury Gate reference semantic profiles

This directory implements a deliberately narrow, deterministic, offline EVM reference model for XGuard P0-2. It turns a normalized multi-call execution plus explicitly bound offline observations into the existing authorization-independent Consequence Graph. It does not execute EVM bytecode, query RPC state, simulate a transaction, sign, broadcast, or produce a cryptographic proof.

Run it without installing dependencies:

```text
npm run test:treasury
npm run treasury:mutation
npm run treasury:demo
```

## Binding model

An exact consequence requires all of the following to agree:

- normalized execution fingerprint;
- chain and target registry entry;
- pinned runtime code hash;
- profile-specific adapter ID and version;
- `REFERENCE_PINNED_EXACT` assurance;
- complete per-call offline evidence coverage; and
- strict calldata/evidence consistency checks.

A missing call, unsupported sibling or child call, unsupported call type, malformed ABI, partial/nonstandard target, code mismatch, adapter mismatch, or evidence mismatch produces `UNKNOWN_EFFECT` with non-complete coverage. The containment kernel therefore returns `UNDETERMINED` unless a definitive `VIOLATION` also exists, and `shouldExecute` remains false.

`REFERENCE_OFFLINE_EVIDENCE` is a transparent fixture provenance label. It is not a receipt, trace, RPC response, cryptographic state proof, or production attestation. Registry addresses and runtime code hashes in the example fixtures are synthetic and make no claim about a live network deployment.

## Supported profiles

| Profile | Selected encodings | Exact consequence source | Boundary |
| --- | --- | --- | --- |
| `ERC20_TRANSFER_V01` | `transfer(address,uint256)`, `transferFrom(address,address,uint256)` | Explicit, code-bound balance delta evidence consistent with calldata | Fee-on-transfer, proxy/code mismatch, nonstandard behavior, or incomplete evidence is `UNDETERMINED`. |
| `TOKEN_AUTHORITY_CHANGE_V01` | ERC-20 `approve(address,uint256)`; selected Permit2 `approve(address,address,uint160,uint48)` | ERC-20 allowance before/after observations consistent with calldata | Permit2 amount and expiration are decoded, but expiration/nonce cannot be fully represented by Consequence Graph v0.1, so Permit2 remains `UNDETERMINED`. |
| `SWAP_EXACT_IN_V01` | V2 `swapExactTokensForTokens`; V3 `exactInputSingle` selected static tuple | Actual balance and allowance observations consistent with decoded token pair, recipient, and amount-in | Calldata `amountOutMinimum` is never treated as observed inflow. Unsupported router shapes or incomplete evidence are `UNDETERMINED`. |

The authorization-relevant projection helper exists only to compare routes after full graphs have been built. It does not replace the graph, erase provenance, or authorize execution.

## Files

- [`src/abi.mjs`](src/abi.mjs): dependency-free strict ABI decoding for the selected encodings.
- [`src/model.mjs`](src/model.mjs): normalized execution and evidence validation.
- [`src/registry.mjs`](src/registry.mjs): chain/target/code/profile/adapter binding.
- [`src/builder.mjs`](src/builder.mjs): public consequence builder and route projection.
- [`examples/treasury-demo.mjs`](examples/treasury-demo.mjs): runnable PASS / VIOLATION / UNDETERMINED Treasury Gate cases.
- [`tests/adapters.test.mjs`](tests/adapters.test.mjs): decoder, profile, binding, composition, and regression tests.
- [`tests/mutation.test.mjs`](tests/mutation.test.mjs): lightweight fail-closed evidence mutations.

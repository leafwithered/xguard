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

| Profile | Supported | Requires evidence/state | Unsupported / unknown conditions |
| --- | --- | --- | --- |
| `ERC20_TRANSFER_V01` | Selected pinned `transfer(address,uint256)` and `transferFrom(address,address,uint256)` exact-transfer semantics | Subject-oriented balance delta evidence consistent with calldata | Fee-on-transfer, proxy/code mismatch, nonstandard behavior, unrelated subject, or incomplete evidence is `UNDETERMINED`. |
| `TOKEN_AUTHORITY_CHANGE_V01` | Pinned ERC-20 `approve(address,uint256)`; decoding for selected Permit2 `approve(address,address,uint160,uint48)` | ERC-20 allowance before/after; Permit2 owner/token/spender/amount/expiration/nonce observations | Permit2 expiration/nonce cannot be represented by Consequence Graph v0.1, so Permit2 remains `UNDETERMINED` even with consistent observations. |
| `SWAP_EXACT_IN_V01` | Selected pinned V2 `swapExactTokensForTokens` and V3 `exactInputSingle` static tuple | Actual balance and allowance observations consistent with token pair, recipient, amount-in, and minimum-output lower bound | Calldata `amountOutMinimum` is never treated as observed inflow. Other router shapes, callbacks, or incomplete evidence are `UNDETERMINED`. |

The runnable matrix includes `9500 USDC → observed output 4` as `PASS`, and `8000 USDC swap + MAX_UINT persistent approval` as `VIOLATION`. Both are computed through decoding, evidence interpretation, graph construction, and containment.

The authorization-relevant projection helper exists only to compare routes after full graphs have been built. It does not replace the graph, erase provenance, or authorize execution.

## Files

- [`src/abi.mjs`](src/abi.mjs): dependency-free strict ABI decoding for the selected encodings.
- [`src/model.mjs`](src/model.mjs): normalized execution and evidence validation.
- [`src/registry.mjs`](src/registry.mjs): chain/target/code/profile/adapter binding.
- [`src/builder.mjs`](src/builder.mjs): public consequence builder and route projection.
- [`examples/treasury-demo.mjs`](examples/treasury-demo.mjs): runnable PASS / VIOLATION / UNDETERMINED Treasury Gate cases.
- [`tests/adapters.test.mjs`](tests/adapters.test.mjs): decoder, profile, binding, composition, and regression tests.
- [`tests/mutation.test.mjs`](tests/mutation.test.mjs): lightweight fail-closed evidence mutations.

# Experimental Safe transaction guard

This directory contains a local-only, recovery-first Solidity experiment implementing the current Safe transaction-guard callback ABI. It is a bridge from XGuard's off-chain semantic authorization path to one exact Safe-produced transaction hash. It is not a production Guard, a Module Guard, a Safe deployment, or an independently audited integration.

The intended reference flow is:

```text
semantic evaluation
→ proof reconstruction
→ authorization and evidence authentication
→ Safe-bound runtime check
→ trusted runtime authorizer
→ exact SafeTxHash credential
→ transaction guard pre-check
→ single-use credential consumption
→ Safe execution
→ matching post callback
```

The on-chain Guard does not compile a Manifest, reconstruct a Consequence Graph, verify a P0-3 proof, or verify Ed25519 attestations. It trusts the configured `runtimeAuthorizer` to have completed those checks before registering an exact credential. Compromise of that authorizer can authorize arbitrary exact transactions for the configured Safe. A production design would need a separately reviewed trust mechanism such as threshold authority, EIP-1271, an on-chain verifier, or another hardened attestation system.

## Interoperability target

`XGuardExperimentalSafeGuard` implements the current Safe `ITransactionGuard` callback signatures:

- `checkTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes,address)`
- `checkAfterExecution(bytes32,bool)`
- ERC-165 `supportsInterface(bytes4)`

It reports support for the official transaction-guard interface ID `0xe6d7a83a` and IERC-165 ID `0x01ffc9a7`. Only minimal interoperability declarations are included; no Safe implementation, vendored Safe ABI, or upstream contract source is copied.

The tests use `SafeExecutionHarness`, explicitly marked `SAFE_CALLBACK_COMPATIBILITY_HARNESS`. It models the critical callback order but is not official Safe code and does not establish full compatibility with any particular Safe release. No actual Safe v1.5.0 end-to-end test is included.

## Transaction identity and nonce ordering

The Guard never implements Safe EIP-712 hashing. During `checkTransaction`, it calls the configured Safe's own `getTransactionHash` and uses that returned `bytes32` as the credential key. All transaction fields passed by the Safe are included in that call.

Safe increments its nonce after deriving the transaction hash and before invoking the Guard. Therefore the callback observes `currentSafeNonce = transactionNonce + 1`. The Guard requires a nonzero current nonce and uses `transactionNonce = currentSafeNonce - 1`. The compatibility harness and tests explicitly model this off-by-one boundary.

## Credential and transaction-path consumption

A credential binds the configured Safe, current chain, exact Safe-produced hash, Safe transaction nonce, proof and Manifest fingerprints, authorization and evidence attestation fingerprints, runtime trust-configuration fingerprint, sequence identifier hash, and validity interval.

The state machine is deliberately one-way:

```text
NONE → ACTIVE → CONSUMED
NONE → ACTIVE → REVOKED
```

`CONSUMED` and `REVOKED` entries cannot be reactivated. The Guard marks an active credential consumed before allowing Safe execution. This storage update is in the same EVM transaction as execution: a complete outer revert rolls it back, while an inner target failure followed by a successfully completed Safe transaction leaves the credential consumed along with the Safe nonce.

This demonstrates single-use credential consumption within the Safe transaction's EVM state transition. It does not solve distributed or off-chain replay, and it provides no persistent service-level availability guarantee.

Successful pre-check records `pendingSafeTxHash`. The post callback must come from the same configured Safe and carry the same hash before pending state is cleared. A nested transaction callback while pending exists reverts. `checkAfterExecution` records only Safe-reported EVM call success; it does not verify semantic post-state and does not implement an Atomic Runtime Invariant.

## Recovery

The only credential-free path is the exact owner-signed Safe self-call:

```text
to        = configured Safe
value     = 0
operation = CALL
data      = abi.encodeCall(setGuard, (address(0)))
```

The Guard checks an exact 36-byte encoding, the Solidity-derived `setGuard(address)` selector, and a zero address argument. A nonzero replacement Guard, trailing calldata, another selector, another target, nonzero value, or delegatecall receives no bypass. Recovery still relies on the Safe's normal owner-signature checks, which occur before the callback. There is no EOA or runtime-authorizer emergency-disable function. Recovery also records the pending hash so the matching post callback remains valid after the Safe removes the Guard.

## Local commands

These commands require a pre-existing Foundry installation with Solidity 0.8.24 already available locally:

```text
npm run safe:guard:test
npm run safe:guard:demo
```

The configuration uses Foundry offline mode. Do not install dependencies or allow compiler downloads as part of this profile.

## Limitations

- Transaction Guard callbacks only; module execution is a separate surface and is not covered.
- Only Safe operation `CALL` is accepted; `DELEGATECALL` reverts.
- One immutable Safe and one immutable runtime authorizer per Guard instance.
- No proxy, upgradeability, governance, deployment, live RPC, signature parser, or arbitrary external verifier.
- No official Safe end-to-end test in this repository.
- No post-state semantic guarantee.
- No audit, production hardening, gas certification, recovery audit, or real-funds safety claim.

**EXPERIMENTAL / LOCAL ONLY / PRE-PRODUCTION / NOT AUDITED / NOT PRODUCTION-READY / DO NOT USE WITH REAL FUNDS / NO LIVE DEPLOYMENT.**

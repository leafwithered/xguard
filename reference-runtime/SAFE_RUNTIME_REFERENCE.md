# Safe-bound reference execution gate

This directory contains XGuard's dependency-free, in-memory reference gate for one narrow execution profile: a single Safe `CALL` whose `to`, `value`, and `data` exactly match the single root call independently reconstructed from an authenticated P0-3 proof.

The gate accepts only `xguard-safe-transaction-v0.1` with `executionType: SAFE_TRANSACTION`. `MODULE_TRANSACTION` and `DELEGATECALL` are explicit unsupported boundaries and always block. Every Safe field, including gas, refund, and nonce fields, is included in the domain-separated `XGUARD_SAFE_TRANSACTION_V01` SHA-256 fingerprint. This fingerprint is not a Safe EIP-712 hash. The reference implementation does not derive or claim a Safe transaction hash because it does not include an independently verified Keccak implementation.

The caller must pin both the Safe transaction fingerprint and the runtime trust-configuration fingerprint out of band. The latter covers the strict runtime policy plus both P0-3.1 trust sets. The gate then reruns proof reconstruction and both trust verifiers, checks the exact Safe/proof mapping, requires the exact reference nonce, constructs the complete Safe execution binding, and checks replay state. Caller-supplied booleans are never accepted as verification evidence.

`checkSafeAuthorization` is pure with respect to replay state. `consumeSafeAuthorization` synchronously performs the full check and records a consumed identity only after every check passes. A failed call does not consume. The ledger treats an absent identity as `UNUSED` and records the Safe transaction fingerprint, proof fingerprint, sequence identifier, Safe address, chain, and nonce as `CONSUMED` in one synchronous operation.

## Security boundary

This is an offline reference, not a Safe module, signer, transaction service, RPC client, broadcaster, or key holder. It cannot execute or sign a transaction. Its nonce state is caller-supplied `REFERENCE_RUNTIME_STATE`; it is not independently observed chain state.

The replay ledger is process-local memory. It is not distributed, durable, crash-safe, rollback-resistant, or synchronized with a Safe. Process restart loses it. Concurrent processes can race. Recovery, durable storage, idempotency, locking, and reconciliation are deployment responsibilities outside this profile.

There is an unavoidable time-of-check/time-of-use boundary between checking reference state and any later external execution. A stale or adversarial state provider can cause denial of service, and an operator can always decline to consume an otherwise eligible authorization. These availability failures must never be converted into permission.

A future in-path Safe Guard could block every account transaction if it failed or were misconfigured. Such a component would require independent auditing, a recovery and emergency process, and carefully designed upgrade or disable paths. None is implemented here. This profile also performs no semantic post-state verification and does not implement an Atomic Runtime Invariant.

Run the deterministic ten-case demo with:

```text
npm run safe:demo
```

**PRE-PRODUCTION REFERENCE. NOT AUDITED. NOT FOR REAL FUNDS.**

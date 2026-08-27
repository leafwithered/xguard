# Reference authorization and evidence trust profile v0.1

P0-3.1 separates three independent questions:

1. **Reconstruction validity** — does the hash-bound package independently rebuild to the supplied semantic artifacts? `verifyAuthorizationProof()` returns `VALID`, `INVALID`, or `UNSUPPORTED`.
2. **Authorization authenticity** — did an externally trusted policy authority authenticate the exact Manifest for the subject? `verifyAuthorizationAttestation()` returns `AUTHENTIC`, `INVALID`, or `UNSUPPORTED`.
3. **Evidence authenticity** — did an independently configured trusted evidence issuer authenticate the exact execution, evidence, registry, profiles, subject, chain, coverage, and evaluation time? `verifyEvidenceAttestation()` returns `AUTHENTIC`, `INVALID`, or `UNSUPPORTED`.

Only reconstruction `VALID` + authorization `AUTHENTIC` + evidence `AUTHENTIC` + current validity/freshness + reconstructed `PASS`/`COMPLETE` can produce `WOULD_EXECUTE`. Missing trust context blocks with `AUTHORIZATION_TRUST_REQUIRED` or `EVIDENCE_TRUST_REQUIRED`.

## Reference authentication profile

Both attestation types use Node's standard-library Ed25519 implementation. Signatures are canonical unpadded base64url over domain-separated canonical JSON bytes. Authorization and evidence use different domains:

- `XGUARD_AUTHORIZATION_ATTESTATION_V01`
- `XGUARD_EVIDENCE_ATTESTATION_V01`

Attestations do not carry public keys. The verifier resolves `issuerId` + `keyId` only from separate external trust sets. Trust entries bind the exact Ed25519 SPKI public key, account or semantic-profile scope, ACTIVE/REVOKED status, and key-validity interval. Authorization and evidence trust sets are independent.

Tests generate ephemeral Ed25519 key pairs in process memory. Private keys are never written, logged, exported into fixtures, or committed.

## Claim boundary

The authorization issuer is a configured **Trusted Policy Authority Reference Profile**. This does not prove wallet ownership, Safe ownership, EIP-1271 validity, custody policy, MPC participation, or production key management.

An evidence attestation says only that a specifically trusted issuer authenticated the exact offline evidence package. It is not an Ethereum state proof, live-RPC verification, transaction-receipt proof, or cryptographic guarantee that the evidence is true.

This reference gate has no authoritative nonce consumer and does not provide runtime replay prevention.

Run:

```text
npm run test:trust
npm run treasury:authenticated-demo
```

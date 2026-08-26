# XGuard authorization API and reference client specification

> **PRE-PRODUCTION REFERENCE SPECIFICATION — NOT AUDITED — NOT PRODUCTION READY**

Specification ID: `xguard-api-sdk-spec-v0.1-draft`

This document defines the proposed transport contract for XGuard authorization and independent verification artifacts. The canonical machine-readable interface is [OpenAPI](../openapi/xguard-authorization.openapi.yaml). The TypeScript code in the [reference client](../reference-client/README.md) demonstrates client-side request and response handling with local fixtures; it is not a hosted SDK or verifier.

Normative terms `MUST`, `MUST NOT`, `SHOULD`, and `MAY` apply only to an implementation that declares conformance to this draft.

## 1. Scope

The reference interface has two operations:

| Operation | Purpose | Security result |
| --- | --- | --- |
| `POST /authorize` | Evaluate complete, explicit authorization artifacts against a proposed execution under a supported semantic profile. | `PASS`, `VIOLATION`, or `UNDETERMINED` |
| `POST /verify` | Independently verify a Proof or Attestation package using caller-selected trust inputs. | `VALID`, `INVALID`, or `UNSUPPORTED` |

These operations do not sign, broadcast, execute, hold keys, select trust roots, infer missing authority, or promise service availability. HTTP success means only that the operation completed; clients MUST inspect the security result.

## 2. Authorization

An `AuthorizeRequest` supplies all authority and evaluation inputs explicitly:

```ts
interface AuthorizeRequest {
  interfaceVersion: "xguard-api-sdk-spec-v0.1-draft";
  profile: "ERC20_TRANSFER_EXACT_V01";
  proposedExecution: ProposedExecution;
  authorizationManifest: AuthorizationManifest;
  evaluationContext: EvaluationContext;
  trustedSemanticRegistry: SemanticTargetRegistry;
}
```

The operation MUST validate versions, recompile the Manifest to Invariant IR, resolve semantics from the independently supplied trusted registry, derive the supported consequence graph, and recompute containment. Supplied IR, graph, fingerprints, or prior decisions MUST NOT be accepted as authority.

The response decision is closed:

- `PASS`: all supported consequences are proved within the explicit boundary;
- `VIOLATION`: at least one consequence is outside the boundary; or
- `UNDETERMINED`: containment cannot be proved because support, semantics, evidence, or context is incomplete.

Only `PASS` is proof-eligible. `PASS` is not a global safety statement, a transaction-validity statement, or permission to skip independent verification and enforcement.

## 3. Verification

`VerifyRequest` accepts either an Authorization Proof Package or an Authorization Attestation Package. Trust inputs—including registry, trusted key state, expected issuer, expected environment, and verification time—must be chosen outside the untrusted package.

Verification results are:

- `VALID`: the exact supported artifact verified and its recomputed containment is `PASS`;
- `INVALID`: the artifact, trust binding, or containment failed; or
- `UNSUPPORTED`: a security-critical version, profile, or semantic identity is not supported.

Containment `VIOLATION` or `UNDETERMINED` can never produce `VALID`. Unknown security-critical versions and enums MUST fail closed and MUST NOT be silently downgraded.

## 4. Versioning and wire rules

Interface versions and protocol-object versions are independent. Removing or renaming fields, widening a security-relevant profile, or changing result meaning requires an explicit version change.

JSON inputs SHOULD be parsed using a strict parser that rejects malformed UTF-8, duplicate keys, trailing data, unsafe integer encodings, and forbidden prototype keys. Protocol integers that may exceed the JavaScript safe-integer range use canonical decimal strings. Addresses and hashes use their specified canonical forms.

The draft defines no availability, retry, idempotency, request-identifier, or response-byte-determinism guarantee. Deterministic semantic results require the same complete normalized artifacts, supported profile, trust inputs, and evaluation or verification time.

## 5. Reference TypeScript client

The public reference client exposes:

- `XGuardReferenceClient` for strict request and response envelopes;
- `FixtureTransport` for reading the indexed local response examples;
- `shouldExecute`, which returns true only for authorization `PASS`; and
- `isValidVerification`, which returns true only for `VALID` with `PASS` containment.

The fixture transport does not implement semantic compilation, containment, signature verification, network access, or execution. Its examples demonstrate API handling only. See the [reference client README](../reference-client/README.md).

## 6. Error handling

A conforming client MUST distinguish malformed requests, malformed or contradictory responses, unsupported interface or protocol versions, and transport failures.

Errors, missing evidence, unknown meanings, timeouts, and unavailable verification MUST NOT be coerced into `PASS` or `VALID`.

## 7. Current boundary

This repository contains a proposed contract and developer integration materials. It does not contain a production hosted service, production verifier, production runtime issuer, wallet integration, custody integration, all-EVM semantic engine, or audited enforcement deployment.

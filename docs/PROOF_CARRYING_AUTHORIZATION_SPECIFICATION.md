# Proof-Carrying Authorization specification

> **PRE-PRODUCTION REFERENCE SPECIFICATION — NOT AUDITED — NOT PRODUCTION READY**

Specification ID: `xguard-proof-carrying-authorization-v0.1-draft`

Proof-Carrying Authorization (PCA) is an integration pattern in which a proposed execution is accompanied by enough versioned data for an independent verifier to reconstruct the bounded authorization decision. Authentication is an optional second layer that identifies an externally trusted issuer of one exact valid proof.

This specification composes the current reference object families without modifying them:

- Authorization Proof Package v0.2;
- Authorization Attestation Package v0.2;
- Semantic Target Registry/Binding v0.1;
- Manifest and IR v0.3;
- Consequence Graph v1 and Containment Result v0.3; and
- Trusted Authorization Key Set / Trust Bundle v0.1.

PCA is not a synonym for safety, transaction validity, execution, or approval by XGuard. It is a portable verification envelope with explicit trust inputs and bounded claims.

## 1. Roles

| Role | Responsibility | Must not assume |
| --- | --- | --- |
| Authorizing workflow | Captures explicit authority and produces a Manifest | Analysis output or natural language can fill missing authority |
| Proof builder | Validates components, recompiles IR and graph, recomputes containment, emits Proof v0.2 | A supplied IR, graph, Registry, or PASS result is trustworthy |
| Attestation issuer | Re-verifies an eligible proof and authenticates its exact fingerprint under a trusted operational key | Signing makes the execution globally safe or one-time |
| Carrier | Transports proof/attestation bytes unchanged | Possession implies authority or trust |
| Independent verifier | Supplies its own trusted Registry, trusted key state, expected issuer/environment, and verification time | Package-embedded data can nominate its own trust roots |
| Enforcement consumer | Applies a separately specified execution-time policy and replay rule | Offline `VALID` alone authorizes state mutation |

One component MAY perform multiple roles, but the trust inputs and validation steps remain logically separate.

## 2. Claim levels

PCA defines two carrier levels:

These are claim layers, not assurance levels, certification grades, or security ratings.

### 2.1 Reproducible proof

A valid `xguard-authorization-proof-package-v0.2` establishes that, under the verifier-selected trusted semantic Registry:

1. the exact proposed execution and Manifest validate;
2. Manifest v0.3 recompiles exactly to IR v0.3;
3. the execution resolves to the exact Registry binding carried by the package;
4. adapter `ERC20_TRANSFER_EXACT_V01` deterministically rebuilds the exact Consequence Graph;
5. Containment v0.3 recomputes exactly to `PASS`; and
6. every component, protocol identity, Registry fingerprint, Binding fingerprint, and top-level proof fingerprint matches.

The proof is not signed and does not establish who built or approved it.

### 2.2 Authenticated proof

A valid `xguard-authorization-attestation-package-v0.2` additionally establishes that an externally trusted operational Ed25519 key authenticated the exact Proof, Registry fingerprint, and Binding fingerprint under:

- statement `SEMANTIC_TARGET_BOUND_CONTAINMENT_PASS`;
- eligibility profile `xguard-authz-attestation-eligibility-v0.2`;
- one issuer ID and environment;
- one derived key ID; and
- a bounded issuance and expiry interval.

Authentication does not enlarge semantic coverage or strengthen `PASS` into a global claim.

## 3. Proof carrier

### 3.1 Exact package shape

```ts
type AuthorizationProofPackageV02 = {
  packageType: "xguard-authorization-proof-package-v0.2";
  proof: AuthorizationProofV02;
  proposedExecution: ProposedExecutionV01;
  authorizationManifest: AuthorizationManifestV03;
  invariantIR: InvariantIRV03;
  semanticTargetBinding: SemanticTargetBindingV01;
  consequenceGraph: ConsequenceGraphV1;
  evaluationContext: ContainmentEvaluationContextV01;
  containmentResult: ContainmentResultV03;
};
```

The UTF-8 JSON serialization is bounded to 2 MiB. Exact-key validation applies at every level.

The trusted Semantic Target Registry is deliberately absent. The verifier MUST receive it through a trusted host input and MUST require the carried Binding to equal the Registry entry resolved for the execution chain and target.

### 3.2 Proof object

`AuthorizationProofV02` contains exactly:

- `proofType: xguard-authorization-proof-v0.2`;
- `canonicalization: xguard-authz-c14n-v1`;
- `hashAlgorithm: SHA-256`;
- an exact protocol map;
- eight component fingerprints; and
- `authorizationProofFingerprint`.

The exact protocol map binds:

| Component | Identity |
| --- | --- |
| Proposed Execution | `xguard-proposed-execution-v0.1` |
| Manifest | `xguard-authorization-manifest-v0.3` |
| IR | `xguard-invariant-ir-v0.3` |
| Consequence Graph | `xguard-consequence-graph-v1` |
| Evaluation Context | `xguard-containment-context-v0.1` |
| Containment Result | `xguard-containment-result-v0.3` |
| Semantic Target Registry | `xguard-semantic-target-registry-v0.1` |
| Semantic Target Binding | `xguard-semantic-target-binding-v0.1` |
| Compiler Profile | `xguard-proof-semantic-compiler-erc20-transfer-exact-v0.1` |
| Adapter | `ERC20_TRANSFER_EXACT_V01` |

A verifier MUST compare the complete protocol map. It MUST NOT negotiate a “closest” version, translate historical objects, or ignore an unknown component.

### 3.3 Fingerprint set

The proof binds these independently domain-separated SHA-256 fingerprints:

- `executionFingerprint`;
- `manifestFingerprint`;
- `irFingerprint`;
- `graphFingerprint`;
- `contextFingerprint`;
- `containmentFingerprint`;
- `semanticTargetRegistryFingerprint`; and
- `semanticTargetBindingFingerprint`.

The top-level `authorizationProofFingerprint` covers the proof type, canonicalization, hash algorithm, complete protocol map, and complete fingerprint map. It does not replace component reconstruction.

## 4. Proof construction

A conforming builder receives component candidates plus a trusted Registry and performs this ordered process:

1. Validate the complete component envelope and Registry.
2. Validate and normalize Proposed Execution v0.1.
3. Validate and normalize Manifest v0.3.
4. Validate supplied IR v0.3; independently compile Manifest to IR; require full canonical equality.
5. Validate the supplied Binding.
6. Resolve the trusted Binding from the external Registry using execution chain and target.
7. Require the supplied and trusted Bindings to be canonically identical.
8. Compile the graph using the resolved adapter and Binding.
9. Require the compiled and supplied graphs to be canonically identical.
10. Validate Evaluation Context and bind its chain to execution chain and its subject to execution sender.
11. Recompute Containment v0.3 over the validated IR, rebuilt graph, and context.
12. Require the recomputed and supplied containment objects to be canonically identical.
13. Refuse `UNDETERMINED` and `VIOLATION`; continue only for exact `PASS`.
14. Recompute all component fingerprints and the top-level proof fingerprint.
15. Enforce the package byte limit and emit the normalized package.

Construction failure returns no partial “valid proof.” Diagnostic reason codes include invalid structure/trust/profile states, Manifest–IR mismatch, execution–graph mismatch, containment mismatch, `CONTAINMENT_UNDETERMINED`, and `CONTAINMENT_VIOLATION`.

## 5. Proof verification

The minimum verifier API is conceptually:

```ts
verifyAuthorizationProofPackageV02(
  untrustedPackage: unknown,
  trustedSemanticRegistry: unknown
): Promise<
  | { status: "VALID"; reason: "VALID"; package: NormalizedProofPackage }
  | { status: "INVALID"; reason: StableReason; package: null }
>;
```

Verification MUST rebuild the package using the construction algorithm, compare the complete component-fingerprint map, and compare the top-level proof fingerprint. Merely hashing the supplied package, checking the final fingerprint, or reading `semanticResult: PASS` is non-conforming.

`VALID` means valid only for the declared bounded adapter/profile and the exact external Registry snapshot. It is not `SAFE`, `EXECUTABLE`, `FINAL`, `CURRENT_CHAIN_STATE_CONFIRMED`, or `AUTHORIZED_FOR_REPLAY`.

## 6. Authenticated carrier

### 6.1 Exact outer package

```ts
type AuthorizationAttestationPackageV02 = {
  packageType: "xguard-authorization-attestation-package-v0.2";
  authorizationProofPackage: AuthorizationProofPackageV02;
  attestation: {
    payload: AuthorizationAttestationPayloadV02;
    payloadFingerprint: `sha256:${string}`;
    signature: LowercaseHex64Bytes;
  };
};
```

The outer package is bounded to `2 MiB + 16 KiB`.

### 6.2 Signed payload

The payload contains exactly 13 fields:

```ts
type AuthorizationAttestationPayloadV02 = {
  attestationType: "xguard-authorization-attestation-v0.2";
  statementType: "SEMANTIC_TARGET_BOUND_CONTAINMENT_PASS";
  proofProtocol: "xguard-authorization-proof-v0.2";
  proofFingerprint: `sha256:${string}`;
  semanticTargetRegistryFingerprint: `sha256:${string}`;
  semanticTargetBindingFingerprint: `sha256:${string}`;
  eligibilityProfile: "xguard-authz-attestation-eligibility-v0.2";
  issuerId: string;
  environment: "TEST" | "DEVELOPMENT" | "STAGING" | "PRODUCTION";
  algorithm: "ED25519";
  keyId: `sha256:${string}`;
  issuedAt: Uint64String;
  expiresAt: Uint64String;
};
```

The payload fingerprint domain is `XGUARD:AUTHZ:ATTESTATION-PAYLOAD:v0.2`. The Ed25519 signature message uses the separate domain `XGUARD:AUTHZ:ATTESTATION-SIGNATURE:v0.2` and signs the framed canonical payload, not the payload fingerprint alone.

The signature is exactly 64 bytes rendered as 128 lowercase hexadecimal characters. Algorithm negotiation and fallback are not permitted in v0.2.

## 7. External trust inputs

An authenticated verifier receives all of these inputs separately from the carrier:

1. a trusted Semantic Target Registry snapshot;
2. a validated Trusted Authorization Key Set, or a Trust Bundle plus pinned root inputs from which that key set is derived;
3. verification context `xguard-authorization-attestation-verification-context-v0.1` containing:
   - `verificationTime`;
   - `expectedEnvironment`; and
   - `expectedIssuerId`.

None may be selected solely from the untrusted attestation package. In particular:

- an embedded Registry cannot trust itself;
- a public key accompanying a signature cannot trust itself;
- a self-signed or package-nominated root cannot trust itself;
- issuer and environment strings in the payload do not set verifier expectations; and
- ambient machine time MUST NOT silently replace the explicit verification time.

## 8. Attestation issuance

Attestation issuance is eligible only when:

1. Proof v0.2 independently verifies `VALID` under the issuer-selected trusted Registry;
2. containment is exactly `PASS`;
3. the signer identity derives to the declared key ID and matches one trusted operational-key record;
4. the key is `ACTIVE` for issuance;
5. `issuedAt < expiresAt`;
6. lifetime is at most 300 seconds;
7. issuance is not earlier than proof evaluation and proof age at issuance is at most 300 seconds;
8. issuance and expiry fit inside the Manifest validity window; and
9. issuance and expiry fit inside the key validity window.

The protocol constructor accepts an injected signer abstraction. This specification does not define or authorize a live signer service, real key custody, environment-secret loading, KMS/HSM integration, or production issuance.

## 9. Attestation verification

A conforming verifier performs, at minimum:

1. envelope/size and exact-key validation;
2. payload/protocol/algorithm validation;
3. payload-fingerprint recomputation;
4. complete embedded Proof v0.2 verification under the external Registry;
5. equality checks for Proof, Registry, and Binding fingerprints in the signed payload;
6. containment `PASS` confirmation;
7. external trusted-key-set validation;
8. explicit verification-context validation;
9. issuer and environment expectation matching;
10. operational key resolution and current key-status/time checks;
11. Ed25519 signature verification over the domain-separated canonical payload;
12. attestation issuance/expiry/lifetime/proof-age rules; and
13. current Manifest validity at `verificationTime`.

Only complete success returns `VALID`. Any failed check returns `INVALID` with no normalized package. A verifier MUST NOT return a partially valid state such as “signature valid, proof unchecked” as authorization eligibility. Diagnostic UIs MAY show completed subchecks if the overall state remains visibly invalid.

## 10. Result semantics

| Result | Meaning | Permitted consumer action |
| --- | --- | --- |
| Proof `VALID` | Exact bounded proof recomputed under selected Registry | Display/store as reproducible eligibility evidence |
| Attestation `VALID` | Proof is valid and exact proof/Registry/Binding was authenticated by selected trust state within time bounds | Display/store as authenticated eligibility evidence |
| `INVALID` | At least one required structural, semantic, fingerprint, trust, signature, or time check failed | Refuse authorization use |
| Unsupported profile | Active verifier has no semantics for the declared object/profile | Refuse; do not downgrade or guess |
| Containment `VIOLATION` | Modeled consequence exceeds authority | Refuse proof creation/use |
| Containment `UNDETERMINED` | Required fact is not established | Refuse proof creation/use |

Transport success, deserialization success, and a well-formed signature are not PCA validity results.

## 11. Portability and storage

PCA packages are intended to be portable JSON artifacts. A carrier SHOULD preserve exact UTF-8 bytes when possible, but verifiers operate on strict parsed values and protocol canonicalization rather than pretty-print formatting.

Artifact stores MAY index:

- top-level proof fingerprint;
- attestation payload fingerprint;
- issuer/environment/key ID;
- Manifest authorization ID;
- Registry and Binding fingerprints; and
- issuance/expiry metadata.

Indexes are discovery aids and MUST NOT replace verification. Stores MUST NOT accept secrets, private signing material, seed phrases, wallet credentials, or provider credentials as PCA metadata.

## 12. Replay and enforcement boundary

Proof v0.2 binds the proposed execution fields, but PCA verification by itself is repeatable. Attestation expiry narrows time; it does not provide single use. Neither proof nor attestation consumes authoritative replay state.

An enforcement consumer therefore requires a separate profile that binds the PCA artifact to an execution identity and checks authoritative state at the mutation boundary. Candidate identities include a Safe transaction hash plus nonce or another account-native, atomically consumed execution identifier.

The consumer MUST recheck all data identified by its profile, current time/revocation policy, and any chain-state assumption it relies on. A prior offline `VALID` result MUST NOT be cached as unconditional permission to execute later.

This document specifies the carrier and verification contract only. Current reference does not implement atomic pre/post-state invariant enforcement. This document does not authorize deployment or define a production enforcement service.

## 13. Privacy and disclosure

The carrier contains public execution metadata, calldata, authorization scope, graph effects, fingerprints, issuer metadata, and time bounds. Although it contains no required secret, it may reveal commercially or personally sensitive intent.

Implementations SHOULD define retention, access, redaction, and sharing policies. Redacting or selectively disclosing a bound field creates a different artifact and invalidates the existing fingerprints/signature unless a future selective-disclosure protocol is explicitly versioned.

## 14. Interoperability requirements

Independent implementations MUST:

- strictly parse wire JSON before ordinary in-memory handling;
- implement `xguard-authz-c14n-v1` and every fingerprint domain independently;
- validate rather than trust supplied normalized objects;
- rebuild Manifest→IR, execution→graph, and IR×graph×context→containment;
- require external Registry and key trust inputs;
- compare complete objects and fingerprint maps;
- preserve stable invalid reasons where supported; and
- refuse unknown versions and unsupported profiles.

Agreement between two implementations is evidence of interoperability, not proof that the specification is complete or that every semantic assumption is correct.

## 15. Explicit non-claims

A PCA `VALID` result does not establish:

- global transaction safety or non-malicious target behavior;
- semantic coverage beyond `ERC20_TRANSFER_EXACT_V01` in the current documented proof profile;
- future or execution-time target code identity;
- trusted RPC, chain consensus, provider observations, price, MEV, or finality;
- legal identity or legal consent;
- transaction inclusion, success, or one-time execution;
- absence of vulnerabilities; or
- independent audit completion.

These limitations MUST remain adjacent to any user-facing or partner-facing representation of PCA validity.

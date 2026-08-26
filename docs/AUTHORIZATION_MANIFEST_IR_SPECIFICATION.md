# Authorization Manifest v0.3 and Invariant IR v0.3 specification

> **PRE-PRODUCTION REFERENCE SPECIFICATION — NOT AUDITED — NOT PRODUCTION READY**

Specification ID: `xguard-manifest-ir-spec-v0.1-draft`

This document specifies the current authorization language pair:

- `xguard-authorization-manifest-v0.3`; and
- `xguard-invariant-ir-v0.3`.

The Manifest is explicit authority supplied by an authorizing workflow. The IR is a deterministic, non-executable compilation of that authority. Neither object analyzes a transaction, establishes target semantics, signs an artifact, or executes a transaction.

Normative terms `MUST`, `MUST NOT`, `SHOULD`, and `MAY` apply to implementations declaring conformance to this specification. If this prose and the current reference validators disagree, verification MUST fail closed and the disagreement MUST be recorded; prose is not an extension mechanism.

## 1. Security model and non-claims

A valid Manifest establishes only that a bounded authorization statement is well-formed. A valid IR establishes only that a bounded invariant sequence is well-formed. Authorization eligibility additionally requires exact Manifest-to-IR recompilation, a trusted semantic target binding, a reproducible consequence graph, explicit evaluation context, containment `PASS`, and the relevant proof/trust checks.

The following never create Manifest authority:

- an Analysis API result, score, receipt, receipt attestation, or policy decision;
- natural-language intent by itself;
- a decoded selector or ABI shape;
- a simulation or provider response;
- a supplied IR; or
- defaults inferred by a compiler or UI.

Omitted authority is invalid. Unknown consequences remain governed by the explicit unknown-effect policy and cannot be promoted to `PASS` by that policy.

## 2. Common data rules

### 2.1 Wire representation

External representation is UTF-8 JSON. A strict wire parser MUST reject malformed UTF-8, duplicate object keys, trailing data, forbidden prototype keys, non-JSON values, floating-point/exponent encodings where integers are required, unsafe JSON integers, and resource-limit violations.

Every object uses exact-key validation. Unknown, missing, or misspelled fields are invalid, including fields that a consumer does not understand.

### 2.2 Scalar normalization

- `authorizationId` matches `^[A-Za-z0-9._:-]+$`, is 1–64 characters, and is an identifier rather than a source of authority.
- `chainId` is a positive JSON safe integer.
- EVM addresses are canonicalizable 20-byte hexadecimal addresses. All addresses in authority-bearing scopes MUST be nonzero.
- Implementations MUST compare EVM addresses by normalized 20-byte value, not display case.
- `uint256` values are strings matching `0|[1-9][0-9]*`, at most 78 decimal characters, and at most `2^256 - 1`.
- validity values use the same canonical decimal form and are at most `2^64 - 1`.
- Leading zeroes, signs, whitespace, fractions, and exponents are invalid integer encodings.

An authoring API MAY accept mixed-case addresses or unsorted lists and return a normalized Manifest. A committed or fingerprinted Manifest MUST be the normalized value returned by validation. Implementations MUST NOT fingerprint an unnormalized authoring input.

The reference TypeScript Manifest validator is a normalizing in-memory entry point: proof construction and verification operate on its returned normalized Manifest. Therefore acceptance of a mixed-case or unsorted parsed authoring value is not strict-wire conformance and MUST NOT be described as proof that the original representation was canonical. Duplicate-key rejection requires the strict wire parser because an already-parsed JavaScript object cannot retain that evidence.

### 2.3 Canonical ordering

Object-member arrival order is not semantic. `xguard-authz-c14n-v1` sorts object keys during fingerprint canonicalization. Array order is semantic after protocol normalization.

Normalized arrays use these keys:

| Array | Sort and uniqueness key |
| --- | --- |
| Address scopes | normalized address bytes/string |
| Assets | `NATIVE` or `TOKEN:<address>` |
| Approval entries | `<owner>:<token>:<spender>` |
| Operator entries | `<owner>:<token>:<operator>` |
| Constraints | `<type>:<account-scope>:<asset>` |

Duplicate keys are rejected rather than merged. Approval maximums do not distinguish duplicate approval entries: one owner/token/spender tuple may appear only once.

## 3. Authorization Manifest v0.3

### 3.1 Exact top-level shape

```ts
type AuthorizationManifestV03 = {
  manifestType: "xguard-authorization-manifest-v0.3";
  authorizationId: string;
  chainScope: { type: "EVM_CHAIN_ID"; chainId: number };
  subject: Address;
  action: "SWAP" | "ASSET_TRANSFER" | "APPROVAL" | "WRAP" | "UNWRAP" | "CONTRACT_CALL";
  rootTargetScope: { mode: "ONLY"; targets: Address[] };
  nestedTargetScope:
    | { mode: "ONLY"; targets: Address[] }
    | { mode: "NOT_CONSTRAINED"; targets: [] };
  recipientScope:
    | { mode: "ONLY"; recipients: Address[] }
    | { mode: "NOT_APPLICABLE"; recipients: [] };
  assetOutflowScope: {
    mode: "CLOSED";
    accountScope: AccountScope;
    allowedAssets: Asset[];
  };
  approvalPolicy: ApprovalPolicy;
  operatorPolicy: OperatorPolicy;
  validity: { validAfter: Uint64String; validUntil: Uint64String };
  unknownEffectPolicy: "DENY" | "REQUIRE_REVIEW";
  constraints: AssetConstraint[];
};
```

No top-level field is optional.

### 3.2 Account and asset scopes

```ts
type AccountScope =
  | { type: "AUTHORIZING_SUBJECT" }
  | { type: "ADDRESS"; address: Address };

type Asset =
  | { assetType: "NATIVE"; address: null }
  | { assetType: "TOKEN"; address: Address };
```

`AUTHORIZING_SUBJECT` refers to the Manifest `subject`. `ADDRESS` identifies exactly one other account. An absent account scope, an empty object, or any wildcard spelling is invalid.

`assetOutflowScope.mode` is always `CLOSED`. Every known outflow attributed to its `accountScope` must be a member of `allowedAssets`; an empty list means no known asset outflow is allowed for that account scope. It never means all assets.

### 3.3 Target and recipient scopes

- `rootTargetScope` MUST use `ONLY` and contain 1–32 unique nonzero addresses.
- `nestedTargetScope: ONLY` contains 0–32 unique addresses. An empty list means no nested target is allowed.
- `nestedTargetScope: NOT_CONSTRAINED` MUST carry exactly an empty `targets` array. It is an explicit broad policy, not a missing value.
- `recipientScope: ONLY` contains 1–32 unique addresses.
- `recipientScope: NOT_APPLICABLE` MUST carry exactly an empty `recipients` array.

`SWAP`, `ASSET_TRANSFER`, `WRAP`, and `UNWRAP` require `recipientScope: ONLY`. `APPROVAL` and `CONTRACT_CALL` require `recipientScope: NOT_APPLICABLE`.

The same four recipient-bearing action classes require at least one explicit `allowedAssets` entry. This language rule does not imply that every action class has a proof-grade semantic adapter.

### 3.4 Owner-qualified permission policies

Approval and operator authority are separate and always explicit:

```ts
type ApprovalPolicy =
  | { mode: "FORBID_ALL" }
  | {
      mode: "CLOSED_SET";
      approvals: Array<{
        owner: Address;
        asset: { assetType: "TOKEN"; address: Address };
        spender: Address;
        maxRawAmount: Uint256String;
      }>;
    };

type OperatorPolicy =
  | { mode: "FORBID_ALL" }
  | {
      mode: "CLOSED_SET";
      operators: Array<{
        owner: Address;
        asset: { assetType: "TOKEN"; address: Address };
        operator: Address;
      }>;
    };
```

Each list is limited to 48 entries. `owner`, asset address, spender, and operator are nonzero. Permission ownership MUST NOT default to the Manifest subject, transaction sender, token holder, or any graph account.

`FORBID_ALL` denies every known nonzero grant regardless of owner. An exact zero-amount approval is a revocation, not a grant. Under `CLOSED_SET`, a known permission for the wrong owner is unauthorized; a permission whose owner cannot be attributed remains undetermined.

For action `APPROVAL`, the combined number of allowed approval and operator entries MUST be at least one. For other actions, a `CLOSED_SET` MAY be empty and therefore authorizes no entry of that permission family.

### 3.5 Asset constraints

```ts
type AssetConstraint =
  | {
      type: "MAX_ASSET_OUTFLOW";
      accountScope: AccountScope;
      asset: Asset;
      rawAmount: Uint256String;
    }
  | {
      type: "MIN_ASSET_INFLOW";
      accountScope: AccountScope;
      asset: Asset;
      rawAmount: Uint256String;
    }
  | {
      type: "FORBID_ASSET_OUTFLOW";
      accountScope: AccountScope;
      asset: Asset;
    };
```

The array is limited to 48 entries. There may be at most one constraint for a given type/account/asset tuple.

Required constraint families are:

| Action | Required constraints |
| --- | --- |
| `SWAP` | at least one maximum/forbidden outflow and at least one minimum inflow |
| `WRAP` | at least one maximum/forbidden outflow and at least one minimum inflow |
| `UNWRAP` | at least one maximum/forbidden outflow and at least one minimum inflow |
| `ASSET_TRANSFER` | at least one maximum/forbidden outflow |
| `APPROVAL` | permission policy requirement; no asset constraint required by the language |
| `CONTRACT_CALL` | no asset constraint required by the language |

Raw amounts are token/native base units. The Manifest carries no decimals, symbol, price, or human-unit conversion.

### 3.6 Validity and unknown effects

`validAfter` and `validUntil` are inclusive Unix-second boundaries represented as canonical uint64 strings. `validAfter` MUST be less than or equal to `validUntil`.

`unknownEffectPolicy` is mandatory:

- `DENY`: unknown effect evidence prevents authorization eligibility.
- `REQUIRE_REVIEW`: unknown effect evidence requires review and still prevents proof-eligible `PASS`.

The labels control disposition and reporting. Neither value converts unknown evidence into established containment.

### 3.7 Resource limits

| Dimension | Limit |
| --- | ---: |
| Authorization ID | 64 characters |
| Addresses per target/recipient scope | 32 |
| Assets in closed outflow set | 32 |
| Approval entries | 48 |
| Operator entries | 48 |
| Asset constraints | 48 |

## 4. Invariant IR v0.3

### 4.1 Exact top-level shape

```ts
type InvariantIRV03 = {
  irType: "xguard-invariant-ir-v0.3";
  sourceManifestType: "xguard-authorization-manifest-v0.3";
  authorizationId: string;
  invariants: AuthorizationInvariantV03[];
};
```

The invariant list contains 1–72 entries. Every entry has exact keys for its type and a positional ID `inv-NNN`, starting at `inv-000` with no gaps. An IR is declarative data. It MUST NOT contain scripts, expressions, callbacks, bytecode, policy source, or evaluator-selected defaults.

### 4.2 Invariant vocabulary

| Invariant | Payload | Cardinality |
| --- | --- | --- |
| `CHAIN_EQUALS` | `chainId` | exactly one |
| `SUBJECT_EQUALS` | `subject` | exactly one |
| `ALLOWED_ACTION_TYPE` | `action` | exactly one |
| `ALLOWED_ROOT_TARGET` | nonempty `targets` | exactly one |
| `NESTED_TARGET_POLICY` | `mode`, `targets` | exactly one |
| `ALLOWED_RECIPIENT` | nonempty `recipients` | exactly one for recipient-bearing actions, otherwise zero |
| `CLOSED_ASSET_OUTFLOW_SET` | `accountScope`, `assets` | exactly one |
| `FORBID_APPROVAL_GRANT` | none | exactly one of this or `CLOSED_APPROVAL_SET` |
| `CLOSED_APPROVAL_SET` | owner-qualified `approvals` | exactly one of this or `FORBID_APPROVAL_GRANT` |
| `FORBID_OPERATOR_GRANT` | none | exactly one of this or `CLOSED_OPERATOR_SET` |
| `CLOSED_OPERATOR_SET` | owner-qualified `operators` | exactly one of this or `FORBID_OPERATOR_GRANT` |
| `MAX_ASSET_OUTFLOW` | account, asset, raw maximum | zero or more |
| `MIN_ASSET_INFLOW` | account, asset, raw minimum | zero or more |
| `FORBID_ASSET_OUTFLOW` | account, asset | zero or more |
| `VALID_AFTER` | `unixSeconds` | exactly one |
| `VALID_UNTIL` | `unixSeconds` | exactly one |
| `UNKNOWN_EFFECT_POLICY` | `policy` | exactly one |

The IR validator repeats the action-dependent recipient, asset, constraint, permission, and validity checks. Structural validity alone is insufficient: a verifier MUST also recompile the Manifest and compare the complete canonical IR.

### 4.3 Deterministic compilation

The compiler validates and normalizes the Manifest, then appends invariants in this exact order:

1. `CHAIN_EQUALS`
2. `SUBJECT_EQUALS`
3. `ALLOWED_ACTION_TYPE`
4. `ALLOWED_ROOT_TARGET`
5. `NESTED_TARGET_POLICY`
6. `ALLOWED_RECIPIENT`, only when `recipientScope` is `ONLY`
7. `CLOSED_ASSET_OUTFLOW_SET`
8. exactly one approval-policy invariant
9. exactly one operator-policy invariant
10. normalized constraints in constraint-key order
11. `VALID_AFTER`
12. `VALID_UNTIL`
13. `UNKNOWN_EFFECT_POLICY`

After the list is complete, the compiler assigns `inv-000`, `inv-001`, and so on by position. Conditional omission of `ALLOWED_RECIPIENT` changes subsequent positional IDs; IDs are not stable names across different Manifest shapes.

The compiler MUST copy normalized values without weakening or combining them. It MUST NOT:

- remove a closed-set entry;
- widen `ONLY` to `NOT_CONSTRAINED`;
- replace an explicit address account with `AUTHORIZING_SUBJECT`;
- infer a permission owner;
- select a looser raw amount;
- discard an unknown-effect policy; or
- preserve a caller-supplied invariant ID.

### 4.4 Canonical IR ordering

An independently supplied IR is canonical only when:

- its positional IDs match its array positions;
- singleton and mutually exclusive invariants have the required cardinality;
- invariant type ranks follow the compilation order above;
- asset constraints are ordered by type rank (`FORBID`, `MAX`, `MIN`), then account key, then asset key;
- all nested lists are normalized, sorted, and duplicate-free; and
- no two entries share the same semantic order key.

Reordering two otherwise valid invariants is invalid. Reassigning IDs after a semantic reorder does not make the IR equivalent.

## 5. Manifest-to-IR verification algorithm

Given untrusted `manifest` and `suppliedIR`, a conforming verifier performs:

1. Strictly parse each wire object and enforce resource limits.
2. Validate and normalize Manifest v0.3.
3. Compile a fresh IR v0.3 from that normalized Manifest.
4. Independently validate `suppliedIR` as IR v0.3.
5. Canonicalize the compiled and supplied IR values under `xguard-authz-c14n-v1`.
6. Require byte-for-byte equality of those canonical values.
7. Return `MANIFEST_IR_MISMATCH` on any structural or semantic difference after both objects validate.

A verifier MUST NOT compare only fingerprints supplied by the package, only invariant types, only a subset of fields, or only the final containment result.

## 6. Fingerprint domains

When used by Proof v0.2, the normalized objects use these independent domains:

| Object | Domain |
| --- | --- |
| Manifest v0.3 | `XGUARD:AUTHZ:AUTHORIZATION-MANIFEST:v0.3` |
| IR v0.3 | `XGUARD:AUTHZ:INVARIANT-IR:v0.3` |

Both use `xguard-authz-c14n-v1` and SHA-256 framing as defined by the Authorization Proof protocol. A Manifest fingerprint and an IR fingerprint are not interchangeable even when they represent the same authority.

## 7. Example: bounded direct token transfer authority

```json
{
  "manifestType": "xguard-authorization-manifest-v0.3",
  "authorizationId": "example.transfer.001",
  "chainScope": { "type": "EVM_CHAIN_ID", "chainId": 196 },
  "subject": "0x1111111111111111111111111111111111111111",
  "action": "ASSET_TRANSFER",
  "rootTargetScope": {
    "mode": "ONLY",
    "targets": ["0x2222222222222222222222222222222222222222"]
  },
  "nestedTargetScope": { "mode": "NOT_CONSTRAINED", "targets": [] },
  "recipientScope": {
    "mode": "ONLY",
    "recipients": ["0x3333333333333333333333333333333333333333"]
  },
  "assetOutflowScope": {
    "mode": "CLOSED",
    "accountScope": { "type": "AUTHORIZING_SUBJECT" },
    "allowedAssets": [
      { "assetType": "TOKEN", "address": "0x2222222222222222222222222222222222222222" }
    ]
  },
  "approvalPolicy": { "mode": "FORBID_ALL" },
  "operatorPolicy": { "mode": "FORBID_ALL" },
  "validity": { "validAfter": "1787673600", "validUntil": "1787673900" },
  "unknownEffectPolicy": "DENY",
  "constraints": [
    {
      "type": "MAX_ASSET_OUTFLOW",
      "accountScope": { "type": "AUTHORIZING_SUBJECT" },
      "asset": { "assetType": "TOKEN", "address": "0x2222222222222222222222222222222222222222" },
      "rawAmount": "1000000"
    }
  ]
}
```

This example expresses bounded authority only. It does not establish that the target is a token, that its decimals are known, that an execution matches this statement, or that containment passes. Those properties require the separately trusted semantic and proof pipeline.

## 8. Validation results

Manifest validation reports bounded issues from:

`INVALID_STRUCTURE`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_ACTION`, `INVALID_ADDRESS`, `MISSING_SCOPE`, `EMPTY_SCOPE`, `IMPLICIT_WILDCARD`, `INVALID_INTEGER`, `INTEGER_OVERFLOW`, `INVALID_VALIDITY_WINDOW`, `UNSUPPORTED_CONSTRAINT`, `DUPLICATE_CONSTRAINT`, and `LIMIT_EXCEEDED`.

IR validation reports bounded issues from:

`INVALID_STRUCTURE`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_INVARIANT`, `INVALID_VALUE`, `NON_CANONICAL_ORDER`, and `LIMIT_EXCEEDED`.

Issue paths identify validation locations and are diagnostic. They are not canonical authorization content unless a containing protocol explicitly binds them.

## 9. Version isolation and unsupported domains

Manifest/IR v0.1 and v0.2 remain historical protocol identities. A v0.3 consumer MUST NOT accept them through field substitution, type-label rewriting, downgrade fallback, or partial translation. A new action, constraint, wildcard, permission family, asset kind, account-scope kind, or changed semantic meaning requires an explicitly versioned protocol change.

The v0.3 language is broader than the current proof-grade runtime profile. The documented direct-transfer profile consumes only a narrow subset, including `ASSET_TRANSFER` with both permission policies `FORBID_ALL`. Valid language objects outside an active semantic adapter/profile remain unsupported for that profile; validity MUST NOT be reported as proof eligibility.

## 10. Explicit non-goals

This specification does not define UI approval capture, legal consent, semantic adapter trust, consequence-graph construction, containment evaluation details, proof packaging, attestation, runtime credentials, key management, deployment, or transaction execution. It does not claim generic EVM coverage or independent audit status.

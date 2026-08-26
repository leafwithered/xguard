# XGuard integration quickstart

XGuard evaluates whether the semantic outcomes of a proposed autonomous-finance execution remain inside explicit authority.

> **Allowed call does not mean authorized outcome.** `VIOLATION` and `UNDETERMINED` both mean block. A `PASS` is only eligible for independent verification and a separately defined enforcement gate.

This repository is pre-production reference material. It is not audited, not production-ready, and must not be used with real funds.

## 1. Validate the public artifact set

Node.js is the only dependency for repository-level validation:

```text
npm run validate
```

The command is offline and read-only. Success ends with:

```text
XGUARD_PUBLIC_REPOSITORY_VALIDATION=PASS
```

This result means the checked public artifacts are syntactically and internally consistent within the validator's scope. It is not a security audit or production-readiness finding.

## 2. Read the three authorization outcomes

The `examples` directory contains indexed response fixtures:

| Outcome | Fixture | Required disposition |
| --- | --- | --- |
| Authorized | [authorize-pass.json](../examples/authorize-pass.json) | Eligible for verification, not automatic execution |
| Outside authority | [authorize-violation.json](../examples/authorize-violation.json) | Block |
| Cannot prove containment | [authorize-undetermined.json](../examples/authorize-undetermined.json) | Block |

Verification fixtures similarly distinguish `VALID`, `INVALID`, and `UNSUPPORTED`. The [undetermined-containment fixture](../examples/verify-undetermined-containment.json) demonstrates that unresolved containment remains non-valid.

## 3. Understand the input boundary

An authorization evaluation requires an Authorization Manifest, a Proposed Execution, an explicit Evaluation Context, and a caller-selected trusted semantic registry for the supported profile.

The evaluator deterministically recompiles the Manifest to Invariant IR, derives supported consequences, and compares those consequences with the authority boundary. It must not infer omitted authority from natural language, a decoded function, a risk score, simulation success, or prior output.

The current reference interface documents the narrow `ERC20_TRANSFER_EXACT_V01` profile. It does not claim generic EVM semantics. Unsupported effects remain `UNDETERMINED`.

## 4. Use the reference client

The [TypeScript reference client](../reference-client/README.md) demonstrates strict result handling against local fixture responses. Its compile and test commands require TypeScript, `ts-node`, and Node type definitions. The minimal versions are declared in `package.json`; this repository does not include installed dependencies or a lockfile.

After providing those dependencies through your own reviewed development environment:

```text
npm run typecheck
npm run test:reference-client
npm run example:basic
npm run example:fail-closed
```

The client and examples do not call a network, verify cryptography, sign, broadcast, or mutate a chain. `WOULD_EXECUTE` in an example means only that the example application's local gates accepted fixed fixture responses.

## 5. Integrate fail closed

```text
proposed execution
  -> authorization evaluation
     -> PASS -> independent verification
        -> VALID + PASS -> application enforcement gate
        -> INVALID / UNSUPPORTED -> BLOCK
     -> VIOLATION / UNDETERMINED -> BLOCK
```

Pin every security-critical version, select trust roots outside untrusted packages, preserve exact result and reason codes, treat unavailable evidence and unknown semantics as non-authorized, and bind downstream execution to the exact verified proposal.

## 6. Continue reading

- [Authorization Manifest and Invariant IR](AUTHORIZATION_MANIFEST_IR_SPECIFICATION.md)
- [Proof-Carrying Authorization](PROOF_CARRYING_AUTHORIZATION_SPECIFICATION.md)
- [Authorization API and reference client](API_SDK_SPECIFICATION.md)
- [External integration guide](EXTERNAL_INTEGRATION_GUIDE.md)
- [OpenAPI contract](../openapi/xguard-authorization.openapi.yaml)
- [Logical schemas](../schemas/README.md)
- [Validation tooling](../scripts/validation/README.md)

Future semantic adapters, benchmark packages, runtime enforcement, custody integration, and broader coverage require separate review. They are intentionally not linked as current repository capabilities.

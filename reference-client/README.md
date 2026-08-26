# XGuard reference authorization client

This directory contains a small, non-production TypeScript client for the proposed XGuard authorization interface. It demonstrates strict request and response handling, separate authorization and verification states, and fail-closed application gates.

It is not a production SDK, semantic evaluator, cryptographic verifier, wallet, signer, cosigner, enforcement service, transaction broadcaster, or hosted API client. It has no production endpoint, authentication, key custody, RPC access, signing, or broadcast capability.

## Run locally

The minimal development dependencies and commands are declared in the repository's `package.json`. After supplying those dependencies in your own reviewed development environment:

```text
npm run typecheck
npm run test:reference-client
npm run example:basic
npm run example:fail-closed
```

The tests and examples read only the indexed response fixtures in [examples/index.json](../examples/index.json). All request identities use obvious synthetic sentinel addresses.

## Minimal API

```ts
import {
  FixtureTransport,
  XGuardReferenceClient,
  isValidVerification,
  shouldExecute
} from "./src";

const client = new XGuardReferenceClient({
  transport: new FixtureTransport({
    repositoryRoot: process.cwd(),
    authorizeOutcome: "PASS",
    verifyOutcome: "VALID"
  })
});
```

`FixtureTransport` reads fixed local response fixtures. It does not compile a Manifest, derive effects, recompute containment, validate signatures, or contact a network. A fixture `PASS` or `VALID` demonstrates client handling only and is not a fresh authorization or verification claim.

`shouldExecute()` returns true only for `PASS`. `isValidVerification()` returns true only for `VALID` with `PASS` containment. The examples still place a separate application gate after both checks.

See [basic-flow.ts](examples/basic-flow.ts) for the successful fixture path and [fail-closed.ts](examples/fail-closed.ts) for blocking behavior.

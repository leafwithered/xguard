# Safe reviewer reproduction

Use an isolated checkout of implementation baseline `9f21c99031a54fea2dfb5218796ae4b59fd5c6cd`, plus the separately reviewed documentation changes if desired. Never load the historical development `.env.local` or use real wallet material.

## Toolchain

Recorded local environment: Node 24.19.0, npm 11.17.0, Foundry 1.7.1, Solidity 0.8.24. TypeScript 5.7.2, ts-node 10.9.2 and pg 8.16.3 are pinned. A fresh machine needs dependency provisioning from the lockfile; this review used existing local dependencies and did not install packages.

Foundry wrappers resolve installed executables and pass `--offline`. On Windows, explicit `EFFECTBIND_FORGE_BIN`, `EFFECTBIND_ANVIL_BIN`, and `EFFECTBIND_SOLC_BIN` can identify existing binaries. No compiler download is needed when the pinned binary is installed.

## Short offline path

```text
npm run validate
npm run kernel:typecheck
npm run test:kernel
npm run test:treasury
npm run treasury:mutation
npm run test:proof
npm run proof:mutation
npm run test:trust
npm run test:safe-runtime
npm run safe:mutation
npm run typecheck
npm run test:reference-client
npm run audit:service
npm run evidence:test
npm run audit:solidity
git diff --check
```

For visible computed examples run `npm run kernel:demo`, `npm run treasury:demo`, `npm run treasury:proof-demo`, `npm run treasury:authenticated-demo`, and `npm run safe:demo`. These do not sign or broadcast live-chain transactions.

## Optional external acceptance

Explicitly opt in to a read-only Ethereum archive endpoint and the pinned block/hash documented in `reference-evidence/tests/official-uniswap-v3-fork.test.mjs`. Then run `npm run evidence:fork`, `npm run safe:official:fork`, and `npm run service:acceptance`. Writes are to disposable local Anvil; PostgreSQL fixtures create a separate temporary WSL cluster. Do not point fixtures at a production DB. An unavailable archive endpoint is an external dependency failure, not a passed security check.

## Historical competition tests

Export `leafwithered/xguard-ai` commit `fd32107810a6bebd7615e2ef0fa481eb22038064` into a separate directory. Its dependency/tooling generation differs from this repository. A bounded source-only regression uses Hardhat `test --no-compile` for calldata, risk fusion, intent, receipt, attestation, policy and mocked OKX simulation tests. This does not verify live credentials, deployed bytecode or a production website build.

No deployment, wallet signature, funds or paid API use is needed. Review logs before asserting success.

# Verification evidence and interpretation

Implementation under review: `9f21c99031a54fea2dfb5218796ae4b59fd5c6cd`. Documentation changes are isolated on a dedicated local review branch; its exact identity is recorded in the owner's evidence package. Review date: 2026-12-03.

Fresh command logs, environment, inventory and independent artifact-hash results are delivered with `XGuard_Technical_Evidence_Report.md` in the owner's recruitment folder. Do not combine overlapping suites, fuzz iterations or nested TAP tests into a new unique-test count.

## Existing verification entry points

| Check | Command | What it establishes |
|---|---|---|
| Repository consistency | `npm run validate` | Syntax, schema/reference and bounded public-artifact checks; not a complete secret scan |
| Kernel | `npm run kernel:typecheck`, `npm run test:kernel` | 85 named tests, deterministic compiler/coverage/allowance regressions |
| Treasury | `npm run test:treasury`, `npm run treasury:mutation` | 58 adapter tests; 11 mutation tests |
| Proof / trust | `npm run test:proof`, `npm run proof:mutation`, `npm run test:trust` | Reconstruction, tamper and trust-boundary regressions |
| Runtime | `npm run test:safe-runtime`, `npm run safe:mutation` | Reference transaction binding/replay regressions |
| Client | `npm run typecheck`, `npm run test:reference-client` | TypeScript compile and six fixture-based client tests |
| Service / adversarial | `npm run audit:service` | Model and hostile-input tests; not PostgreSQL acceptance |
| Local evidence | `npm run evidence:test` | Local Anvil execution plus explicit optional external-suite skips |
| Solidity | `npm run audit:solidity` | Official Guard 37 and experimental Guard 35 tests, including fuzz/invariants |
| External acceptance | `npm run audit:fork` | Requires explicit read-only archive RPC and isolated local PostgreSQL/Anvil |
| Mutation campaign | `npm run audit:mutation` | 13 source mutants; writes mutation artifact; inspect failure cause, not only exit status |

## Independent-review cautions

The lifecycle model test defines its own transition function; it is not exhaustive exploration of the implementation. Signer symlink setup catches Windows EPERM without marking a skipped test, so a green test alone does not prove that branch ran. Mutation tooling labels any nonzero exit as killed; infrastructure/compile failures must be distinguished from assertion detection. Saved coverage reports do not prove current coverage. Stored Slither shape validation is weaker than rerunning the analyzer.

Fresh negative tests are useful evidence, not proof that all adversarial cases are covered. Historical `451` and saved acceptance reports remain separately labeled. See [reproduction](REPRODUCTION_GUIDE.md) and [limitations](KNOWN_LIMITATIONS.md).

## Publication preparation gate

The complete `npm run audit:verify` command passed during publication preparation, including local evidence and both Solidity suites; optional external fork/acceptance suites remain separate. The new read-only historical-manifest investigation passed (102 direct Git-blob matches, 14 terminal-LF differences, 3 CRLF checkout representations). The separate candidate manifest passed its read-only check. Authenticated publication review confirmed the intended administrator, all six remote branches, and absence of tags, releases, Actions runs/artifacts and deployment environments. Final public access is checked separately after the visibility change; these checks do not establish production readiness.

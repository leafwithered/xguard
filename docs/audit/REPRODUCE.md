# Reproduction

Requirements: Node 24.19.0/npm 11.17.0 with `npm ci`; Foundry 1.7.1/Solc 0.8.24; PostgreSQL 16.15 only for acceptance; pinned Slither 0.11.3 for static analysis. Never provide real wallet keys or funds.

Run deterministic offline core checks with `npm run audit:verify`. Run Solidity/fuzz/invariants with `npm run audit:solidity`, service/model/adversarial tests with `npm run audit:service`, static report verification with `npm run audit:static`, and artifact hashes with `npm run audit:manifest`. `npm run audit:all` combines deterministic local gates.

`npm run audit:fork` is explicit external acceptance: it needs local PostgreSQL and a configured read-only Ethereum RPC for the pinned fork. All state changes occur on local Anvil. Its absence is `OPTIONAL_EXTERNAL_DEPENDENCY`, not silently skipped. Windows permission-bit tests are `PLATFORM_SPECIFIC`; symlink rejection still runs. No other security skip is permitted.

The service intentionally refuses startup unless `EFFECTBIND_RUNTIME_MODE=LOCAL_CONTROLLED_TEST`. See `authorization-service/compose.yaml` and tests for ephemeral DB/config/signer setup. Verify `audit/MANIFEST.json` only after checkout matches its candidate commit/tree.

Publication-review correction: the historical manifest has the [documented terminal-blank-line and representation discrepancies](HASH_DISCREPANCY_INVESTIGATION.md). Do not run the generator to overwrite that historical record. Read-only checks are `node audit/scripts/verify-historical-manifest.mjs` and `node audit/scripts/publication-manifest.mjs --check`. `npm run audit:all` includes generation through `audit:manifest`; use `audit:verify` when preserving the historical package.

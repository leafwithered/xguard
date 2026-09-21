# Audit target

| Field | Value |
|---|---|
| Baseline commit | `333880294ce3317198f6bec8db455729dd96483b` |
| Baseline tree | `60ecaee13aa8c90388073369f4bdd99571807a89` |
| Branch | `main` |
| Candidate commit/tree | The local commit containing this file with subject `security: harden effectbind for external audit`; verify with `git rev-parse HEAD HEAD^{tree}` and `npm run audit:manifest` |
| Node / npm | 24.19.0 / 11.17.0 |
| PostgreSQL | 16.15 |
| Forge / Anvil | 1.7.1 / 1.7.1 |
| Solc | 0.8.24 |
| Safe | v1.5.0, commit `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be` |
| Profile | Ethereum Uniswap V3 `exactInputSingle`, pinned profile and fork block |

EffectBind contracts use optimizer 200, via-IR, Paris EVM in `official-safe/foundry.toml`; the local evidence fixture uses optimizer 200 without via-IR. Safe sources are vendored with per-file hashes in `official-safe/vendor/provenance.json`. A dirty tree is not an audit target; the auditor must verify a clean candidate commit.

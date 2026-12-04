# Third-party notices and provenance

This repository vendors official Safe v1.5.0 source under `official-safe/vendor/`, pinned to commit `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`. Preserve its LGPL-3.0 license and notices. File hashes are recorded in `official-safe/vendor/provenance.json`; the source-integrity regression is in `official-safe/tests/fork.test.mjs`. This supersedes the earlier no-vendoring statement.

The Safe source headers specify LGPL-3.0-only. Preserve the upstream license in `official-safe/vendor/LICENSE` and the incorporated GPL-3.0 text in `LICENSES/GPL-3.0-only.txt`. No upstream source or notice was modified for this publication review. Root review-only restrictions do not apply to third-party material or override its independently granted rights.

The optional development dependencies declared in `package.json` are not included in this repository:

| Package | Version | Declared upstream license | Purpose |
| --- | --- | --- | --- |
| TypeScript | 5.7.2 | Apache-2.0 | Reference-client type checking |
| ts-node | 10.9.2 | MIT | Reference-client tests and examples |
| `@types/node` | 22.10.2 | MIT | Node.js type declarations |

Installers and distributors are responsible for obtaining these packages from reviewed sources and retaining their upstream license notices.

The later authorization service declares `pg` 8.16.3 (MIT); transitive packages are pinned in `package-lock.json`. See [audit license inventory](docs/audit/THIRD_PARTY_LICENSES.md) and [SBOM](audit/artifacts/sbom.cdx.json). These records do not themselves settle redistribution obligations. Uniswap runtime contracts are accessed through a bounded profile, not vendored here.

Protocol names and selectors are interoperability references. The experimental Guard's compatibility harness remains distinct from the later official Safe integration. Official source provenance and local/fork tests establish only the pinned compatibility profile, not production certification. Product names and trademarks remain the property of their respective owners.

This notice documents third-party provenance. Original XGuard material uses [technical-review-only terms](LICENSE.review-only.txt); upstream Safe source retains LGPL-3.0-only and is not relicensed. Platform and upstream rights are not restricted by the root terms. Distribution of compiled combined works requires separate compliance review and is not part of this source-only review publication.

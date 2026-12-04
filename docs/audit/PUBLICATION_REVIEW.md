# Publication review status

This is a recruitment and technical-review candidate, not a production release or an independently audited system.

## Rights and upstream material

The owner selected review-only terms for original XGuard material: see [root review terms](../../LICENSE.review-only.txt). Local reproduction and evaluation by hiring teams are permitted. No general commercial exploitation or redistribution rights are granted. Public source availability does not make this an open-source project.

Official Safe v1.5.0 retains its original LGPL-3.0-only source notices and [upstream license](../../official-safe/vendor/LICENSE); the incorporated [GPL-3.0 text](../../LICENSES/GPL-3.0-only.txt) is included too. The root terms do not override rights granted by upstream licenses or applicable platform terms. Safe source provenance is pinned and verified separately. Compiled combined-work distribution is not part of this source-review publication.

## Integrity investigation

The historical audit manifest was generated before an amended commit removed one terminal blank line from each of 14 audit documents. The manifest was not updated. This is a byte-integrity inconsistency with a specific, reproducible cause, not evidence of changed security claims. The historical manifest remains preserved; see the [per-file investigation](HASH_DISCREPANCY_INVESTIGATION.md) for hashes and commits. Three Slither reports have an additional, separately explained CRLF checkout versus LF Git-blob representation difference.

## Authenticated publication review

On 2026-12-04 the intended repository administrator and permissions were verified while the repository was private. All six remote branches were fetched and confirmed to be ancestors of the reviewed implementation. Remote main can advance without overwriting unrelated commits. There were no tags, releases, Actions runs, downloadable artifacts or deployment environments. No logs or packages existed under those endpoints to scan. Repository hooks, deploy keys, Actions secrets and Actions variables were also absent. Workflow default permissions were read-only; review changes introduce no workflow.

Reachable local/remote history and reflog scanning found three known false positives: SHA-256 entries in Safe provenance. The candidate source scan found the same three. No confirmed credential leak or private environment file was identified in the publication set. Local recruitment logs and ignored development material are not included.

The ruleset endpoint reported that the feature was unavailable for the private repository's plan; this was not interpreted as an empty successful response. Classic branch metadata reported no protection. Rulesets are rechecked after public visibility becomes available. This review does not assert hardened repository governance or change unrelated settings.

## Release identity and boundaries

The current source identity is the commit containing this document and `audit/PUBLICATION_MANIFEST.json`. Verify the full listed artifact set with the read-only manifest checker. The original historical manifest is preserved and must not be overwritten to hide its diagnosed discrepancies.

Public accessibility is independently checked after the visibility change before recruitment PDFs are updated. Source publication grants only the root review permission and applicable upstream/platform rights. Residual trust assumptions, bounded semantic support and lack of an independent external audit remain applicable. No contracts or production service are deployed by this publication.

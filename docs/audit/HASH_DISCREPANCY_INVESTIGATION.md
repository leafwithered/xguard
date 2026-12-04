# Historical manifest discrepancy investigation

## Finding and cause

All 14 audit-document differences are explained individually below. Original commit `97bf4029212b5a8b4f796fdbbe8ec9de31271e38` was amended to `9f21c99031a54fea2dfb5218796ae4b59fd5c6cd`. The amend removed exactly one final LF byte (one terminal blank line) from each listed document. Each pre-amend SHA-256 equals the historical manifest entry. All other document bytes are identical. The manifest itself was unchanged across the amend.

The historical manifest is preserved at `audit/MANIFEST.json`, SHA-256 `420965998a41fc56f48f0c736d49324eea8bb9ca7069fd1ea8810e2f143c352b`. Do not regenerate it to conceal the inconsistency. The investigation records both versions in [machine-readable evidence](../../audit/artifacts/hash-discrepancy-investigation.json). The separate publication manifest identifies the new candidate's actual normalized bytes.

| Document under docs/audit | Manifest / pre-amend SHA-256 | Post-amend SHA-256 |
|---|---|---|
| ATTACK_SURFACE.md | 330e44601f46dd364301e2cb2708869d1162c1763169342441449e33c25a2ea4 | 86cb44dd5dfc8cbc1a41b57677c5cf5ddd00d00008bf78e5c1db69956e15f8be |
| AUDIT_SCOPE.md | 3fdf09d863eebdfc9474aabf7dc8774cc2475b858cac2659f1076f1bb419ec59 | 875a0ee211b3f4861b5e80e54360c0b1c8db7aa05e7bb79abb7b0b7ff76eb48a |
| CODE_MAP.md | 47fc159ccfe1764aa9dcf44346199dfddfdf1a118ecfd233a93bb7448a17cf1c | a61d6096a5883bf323aa56d6fc5f722aed3e11d779eb479ddf88d493c224ebc7 |
| CRYPTO_DOMAINS.md | 4f440b02a12f590c15093036aa211de973e6467402cfec1bf6fe40951a61b54c | 0c89c6eca0065854e16e21ef0258b25c9ab1d0b723c1a1e8bc6222ebc7a126e4 |
| DATA_FLOW.md | 91eb13ce23f54464d5f0bdde5fa5f86ed1eef83adab3e9fac23a32e81736e232 | c1b33736ed136d159178b419bdc3071d62705769210e335ed014333d72edd655 |
| KNOWN_ISSUES.md | 69347534944154d6691f3fc2e2928a1f91f1524e3f23395200f74e8e536ded6e | e0290c1d596777e5a4c6d4ec129c5347bc71ac61ebb32b988a06b362c294f488 |
| README.md | 94e5e043b3018f2b7b5690de63f5736b0e8cde1a3af7380d1b56f41a8d439156 | 48a666dbaf1d551b4f2b537010f8cb38509443ac7035f064f8ad8194d8bfbd4f |
| REPRODUCE.md | fd4b10a9a390f274813884b3ddce08a7808998999b7c8b071aab7f956fa8042b | 18a96e8f721f03b408a4dc026319ae54ad8b26abf8642e81e380da3d3f6ff9f1 |
| SECURITY_CHECKLIST_MAPPING.md | ac3d012ffb9286fb597c56a05be20affc3970e12c9c4b010b8a06989adb3afea | 80826fd46ffeb4cd1bfb1f6d38590039aaec3b5f93d43f0652f999885b731bf8 |
| SECURITY_CLAIMS.md | 067f5bf07e3cd7ee80c0a6bd0d3cd069b38951ee72cca679003742afd6bf2074 | 26a2278034011bceb220efe091dced38355af5a5b8821cb9489df2c0c9134500 |
| SECURITY_INVARIANTS.md | 587b9846a5369afbd345bbf50cbb18fa29b883493fec215b4a3d9b3d83438ea3 | 62163f1e139804f3af9a1b2318a1058776dd7af7653909a6d01cf4d6a7cc407e |
| THIRD_PARTY_LICENSES.md | fc36052dc28b1e181cb64ccc555bc5bbef047459d5ebd9e46f503994a30bea99 | 5b4e30c1eeed2f7a4c3acf7dbc6d675b52405dc087742950c5911348e8dfaf13 |
| THREAT_MODEL.md | 11e94feba69b445a111d8979a184375192f6e6e750b9ab1de0d8bce4235368f4 | bba9af53e99bf4956162df741268446dea436e31dcf0e5e511bbbc6f740261fe |
| TRUST_BOUNDARIES.md | 421592ae3352a5f608f543a8e1a5e92023b70a939811d44c8b918daf4313e2e8 | 76a0df782e7a5a8d3803a7e6fb73e77dff8c12a491984f1921606ccc4fbfecde |

## Additional cross-platform representation issue

The three stored Slither JSON reports match the historical manifest in their CRLF checkout representation. Their Git blobs use LF and therefore have different hashes. This is separate from the 14 amended documents. The machine-readable record includes both hashes and proves the CRLF representation match. Future candidate hashing explicitly normalizes CRLF to LF for UTF-8 text, preserves every other byte including terminal blank lines, and hashes binary files as-is.

## Independent reproduction

Run `node audit/scripts/verify-historical-manifest.mjs`. It reads the original manifest and source blobs from baseline commit `9f21c99031a54fea2dfb5218796ae4b59fd5c6cd`, checks the recorded hashes and reconstructs each deleted terminal LF. It does not require the unreachable pre-amend commit to remain available in a fresh clone. It does not rewrite files or report the old manifest as currently valid.

Run `node audit/scripts/publication-manifest.mjs --check` to verify the separately versioned current publication candidate. Historical testing claims remain historical; this byte-level reconciliation is not a security audit.

# Real EVM Evidence V1 — local reference slice

## Status and scope

Two separate profiles are implemented: `LOCAL_V3_FIXTURE_V1` for fast local
regression and `ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1` for acceptance against
official deployed contracts on pinned Ethereum Mainnet fork state. The official
profile passed the narrow acceptance below. Neither profile is a production
simulator, light client, or execution gate. See
[the exact profile boundary](UNISWAP_V3_EXACT_INPUT_SINGLE_PROFILE.md).

## Offline reproduction

Use the already installed Node runtime and Foundry tools. No installation or
compiler download is performed by these commands:

```text
npm run evidence:test
npm run evidence:fork
npm run safe:guard:test
npm run safe:guard:demo
npm run validate
```

The tool resolver searches the user's `.foundry/bin` directory and PATH. Explicit
overrides are `EFFECTBIND_FORGE_BIN`, `EFFECTBIND_ANVIL_BIN`, and
`EFFECTBIND_SOLC_BIN`. Solc must identify itself as 0.8.24. Every Forge package
script passes an absolute compiler path and `--offline`. Missing tools produce
actionable errors, never implicit downloads. Verified here with Forge/Anvil
1.7.1, Solc 0.8.24, Node 24.19.0 and the existing pinned TypeScript dependencies.

Tests launch a dedicated loopback Anvil process on an available port, use unlocked
local accounts without reading their signing keys, compile/deploy the fixture,
and isolate cases with snapshot/revert. Only the process created by the suite is
stopped. No remote chain transaction is sent. Foundry output/cache and existing
node_modules remain ignored.

## Public interfaces

`reference-evidence/src/provider.mjs` exports `JsonRpcEvmEvidenceProvider.collect`.
It performs an actual transaction on the explicitly selected loopback node;
it is NOT a read-only RPC operation. Callers must use a disposable local node and
snapshot/revert, as the tests do. RPC operations have bounded timeouts.

Raw `effectbind-evm-evidence-bundle-v1` observations include:

- Request chain, sender, target, native value, exact calldata, token pair,
  recipient and allowance spender.
- Full transaction and receipt, including status, gas and log information.
- Adjacent pre/post block number, hash, parent hash and timestamp.
- Router bytecode and RPC-computed Keccak identity; both token bytecodes.
- Input balance of sender, output balance of recipient, and relevant allowance
  at the specified pre/post blocks, obtained with `eth_call`.
- Provider method/id, collection time, coverage status and unsupported reasons.

The request and the trusted profile configuration remain externally supplied.
Trust admission requires independently reviewed exact router/token bytecode pins,
not just contract addresses. Profiles and execution context cannot be replaced
by information carried inside a proof.

`model.mjs` validates raw structure and cross-field identities.
`rawEvidenceFingerprint` uses canonical SHA-256; only the collection timestamp is
excluded. The signed envelope still covers that timestamp. Protocol quantities
are decimal strings. Runtime-code configuration fingerprints hash lowercase hex
bytecode text (not Ethereum Keccak); the semantic registry retains its existing
Keccak code-hash format. These are distinct domains and must not be interchanged.

## Independent reconstruction and differential verification

`verification.mjs` exports:

- `verifyObservedBundle`: re-read blocks, code, balances, allowance, transaction
  and receipt using the verifier-selected node. Require an isolated one-transaction
  execution block, adjacent blocks, matching chain, externally pinned transaction
  and block hashes, and an explicit maximum block lag (default zero).
- `evaluateObservedExecution`: rebuild ordinary reference evidence from raw
  observations, run the existing consequence builder and containment kernel,
  and require evaluation time to equal the observed execution block timestamp.
- `compareGraphWithObservations`: compare graph outflow, inflow, allowance,
  counterparty, target and chain against independently read observations, and
  compare state deltas with the reviewed local fixture's expected behavior.
- `createObservedProof` / `verifyObservedProof`: bind the raw fingerprint,
  trusted-profile fingerprint and existing reconstructable authorization proof
  in a domain-separated Ed25519-signed envelope. Reuse existing trust signing
  serialization and the existing independent proof verifier.

The verifier requires external trusted issuer public keys, profile configuration,
manifest/execution/registry fingerprints, transaction/block identity and freshness
policy. The envelope cannot supply its own trusted key. Even a trusted issuer's
correct signature cannot make fabricated state pass independent observation.
This reference interface uses external authority fingerprint pinning rather than
a new production authorization signing/key-management service.

`MATCH` means model and observed token effects agree; it does not mean authorized.
The executed over-limit and wrong-recipient cases are MATCH + VIOLATION.
`MISMATCH` or `INCOMPLETE` forces UNDETERMINED and prevents proof creation.
Proof success returns `OBSERVATION_ONLY`, never WOULD_EXECUTE: the transaction
already occurred on the disposable local node. Native gas cost is recorded in
the receipt but not included in this token-effect authorization projection.

## Fail-closed boundaries

Missing state, unknown code/profile/registry, wrong transaction identity,
non-adjacent or stale blocks, unsupported selector, nonzero native value, failed
execution, provider failure, partial coverage and material differential mismatch
cannot produce an executable PASS through the observed-evidence entry point.
Reverted receipts are collected using explicit gas, rather than depending on
successful gas estimation. Finite allowance consumption and unchanged unlimited
allowance both receive explicit allowance observations and graph nodes.

The pre-existing generic proof verifier still verifies internal semantic
consistency only. A bare legacy proof with LOCAL_ANVIL_EXECUTION provenance is
not independent raw-EVM verification; use `verifyObservedProof` for that claim.

## Official pinned-fork acceptance

The default suite stays network-independent. The official acceptance is explicit:

```text
EFFECTBIND_ENABLE_OFFICIAL_FORK=1
EFFECTBIND_ETHEREUM_RPC_URL=<approved read-only archive endpoint>
EFFECTBIND_FORK_BLOCK=20000000
EFFECTBIND_FORK_BLOCK_HASH=0xd24fd73f794058a3807db926d8898c6481e902b7edb91ce0d479d6760f276183
npm run evidence:fork
```

For this run, `EFFECTBIND_ALLOW_PUBLIC_RPC=1` selected a public read-only archive
endpoint after checking the pinned hash. No credential was stored and all writes
went only to loopback Anvil.

The anchor is Ethereum chain 1, block 20,000,000, parent `0xb390…2bd1`, timestamp
`1717281407`. The official classic SwapRouter `0xe592…1564` reports Factory
`0x1f98…f984` and WETH9 `0xc02a…6cc2`. Factory discovery found usable WETH/USDC
pools for fee tiers 500, 3000 and 10000. The deterministic profile selected the
highest-liquidity 500 pool `0x88e6…5640`.

The test actor acquired WETH through the real WETH9 `deposit()`, approved exactly
0.01 WETH, and executed the official router locally. The acceptance transaction
`0x0488d7f346d2067617fc3485ecb7e046ad55e2a7eeddb3293a8c69014301abff`
produced 38.209282 USDC, reduced exact allowance to zero, traversed router →
derived pool, and returned `38209282`, equal to the independent USDC delta.
Differential was MATCH, containment PASS, and the independently rebuilt proof
VALID. The quote came from `eth_call`; the nonzero minimum was 99% of the quote.
This validates execution semantics and containment, **not price quality**.

The acceptance summary is
[official-fork-20000000.acceptance.json](../reference-evidence/fixtures/official-fork-20000000.acceptance.json).
Official source consistency was checked against pinned v3-periphery commit
`0682387…a5d1` and v3-core commit `d0831dc…ec29`; source SHA-256 values are part
of the profile. `EFFECTBIND_VERIFY_UNISWAP_SOURCE=1` optionally re-fetches them.
On-chain code and getter bindings are always re-read. The USDC proxy slot,
implementation address, and proxy/implementation code identities are bound.

## Recorded local verification

The official fork suite passed 7/7. Final combined counts are reported with the
checkpoint commit. Existing demos, root TypeScript
typecheck, kernel type boundary, repository validation, privacy/wallet/secret
checks and `git diff --check` passed. The Solidity fixture has an expected
block-timestamp comparison lint warning for its deadline check, not a compiler
failure. No dependency versions changed and no installation was performed.

## Remaining trust limits

Independent re-reading uses a verifier-selected local fork node, not an Ethereum
light client, independent consensus, or cryptographic state proof. A compromised
upstream and local node can lie consistently. There is no trace-wide arbitrary
effect discovery, global replay ledger, durable key revocation, or production
enforcement. Multicall, Universal Router, Permit2 execution, general proxy/token
semantics, fee-on-transfer, rebasing and arbitrary nested execution remain
unsupported. No official Safe E2E work was started and no Mainnet transaction
was sent.

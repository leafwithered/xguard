import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { treasuryManifest } from "../../reference-adapters/examples/fixtures.mjs";
import { decodeV3ExactInputSingle } from "../../reference-adapters/src/abi.mjs";
import { JsonRpcEvmEvidenceProvider, startAnvil } from "../src/provider.mjs";
import {
  OFFICIAL, OFFICIAL_PROFILE_ID, collectOfficialSwap, createOfficialForkProof, evaluateOfficialSwap,
  inspectOfficialUniswapProfile, verifyOfficialForkProof
} from "../src/official-uniswap-v3.mjs";

const enabled = process.env.EFFECTBIND_ENABLE_OFFICIAL_FORK === "1";
const requestedBlock = process.env.EFFECTBIND_FORK_BLOCK ?? "20000000";
const expectedBlockHash = process.env.EFFECTBIND_FORK_BLOCK_HASH ?? "0xd24fd73f794058a3807db926d8898c6481e902b7edb91ce0d479d6760f276183";
const publicRpcs = ["https://eth.drpc.org", "https://ethereum.publicnode.com", "https://rpc.flashbots.net"];
const word = value => BigInt(value).toString(16).padStart(64, "0");
const addressWord = value => value.slice(2).padStart(64, "0");

async function rpcSupportsBlock(url) {
  try {
    const response = await fetch(url, { method: "POST", signal: AbortSignal.timeout(12000), headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBlockByNumber", params: [`0x${BigInt(requestedBlock).toString(16)}`, false] }) });
    const body = await response.json(); return body.result?.hash === expectedBlockHash;
  } catch { return false; }
}

async function selectRpc() {
  const explicit = process.env.EFFECTBIND_ETHEREUM_RPC_URL ?? process.env.EFFECTBIND_RPC_URL;
  if (explicit) { if (!await rpcSupportsBlock(explicit)) throw new Error("configured RPC cannot serve the pinned block/hash"); return explicit; }
  if (process.env.EFFECTBIND_ALLOW_PUBLIC_RPC !== "1") throw new Error("NO_FORK_RPC: set an explicit RPC or opt in to public read-only fallback");
  for (const url of publicRpcs) if (await rpcSupportsBlock(url)) return url;
  throw new Error("ARCHIVE_RPC_UNAVAILABLE");
}

async function fetchText(url) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try { const response = await fetch(url, { signal: AbortSignal.timeout(15000) }); if (response.ok) return response.text(); } catch { /* retry authoritative source */ }
  }
  throw new Error(`authoritative source unavailable: ${url}`);
}

test("official Uniswap V3 pinned-fork differential acceptance", { skip: !enabled ? "SKIPPED: NO FORK RPC" : false, timeout: 180000 }, async t => {
  if (process.env.EFFECTBIND_VERIFY_UNISWAP_SOURCE === "1") {
    const sourceFiles = [
      ["deploys", `https://raw.githubusercontent.com/Uniswap/v3-periphery/${OFFICIAL.source.peripheryCommit}/deploys.md`, /e592427a0aece92de3edee1f18e0157c05861564/i],
      ["swapRouter", `https://raw.githubusercontent.com/Uniswap/v3-periphery/${OFFICIAL.source.peripheryCommit}/contracts/SwapRouter.sol`, /contract SwapRouter/],
      ["interface", `https://raw.githubusercontent.com/Uniswap/v3-periphery/${OFFICIAL.source.peripheryCommit}/contracts/interfaces/ISwapRouter.sol`, /function exactInputSingle/],
      ["factory", `https://raw.githubusercontent.com/Uniswap/v3-core/${OFFICIAL.source.coreCommit}/contracts/UniswapV3Factory.sol`, /contract UniswapV3Factory/],
      ["pool", `https://raw.githubusercontent.com/Uniswap/v3-core/${OFFICIAL.source.coreCommit}/contracts/UniswapV3Pool.sol`, /contract UniswapV3Pool/]
    ];
    for (const [name, url, pattern] of sourceFiles) { const source = await fetchText(url); assert.match(source, pattern); assert.equal(createHash("sha256").update(source).digest("hex"), OFFICIAL.source.sha256[name]); }
  }

  const upstream = await selectRpc();
  const anvil = await startAnvil({ chainId: 1, fork: { url: upstream, block: requestedBlock } });
  t.after(() => anvil.stop()); await anvil.ready;
  const provider = new JsonRpcEvmEvidenceProvider({ rpcUrl: anvil.url, sourceId: "LOCAL_ANVIL_PINNED_ETHEREUM_FORK" });
  await provider.rpc("anvil_setBlockTimestampInterval", [1]);
  const forkBlock = await provider.block(`0x${BigInt(requestedBlock).toString(16)}`);
  assert.equal(forkBlock.hash, expectedBlockHash); assert.equal(Number(BigInt(await provider.rpc("eth_chainId"))), 1);
  const identity = await inspectOfficialUniswapProfile(provider, `0x${BigInt(requestedBlock).toString(16)}`);
  assert.equal(identity.profileId, OFFICIAL_PROFILE_ID);
  assert.deepEqual(identity.discoveredPools.map(item => item.fee), [500, 3000, 10000]);
  assert.equal(identity.selectedPool.fee, 500);

  const [actor, other] = await provider.rpc("eth_accounts");
  const amountIn = "10000000000000000";
  async function send(to, data, value = "0") {
    const hash = await provider.rpc("eth_sendTransaction", [{ from: actor, to, data, value: `0x${BigInt(value).toString(16)}`, gas: "0x7a1200" }]);
    for (let index = 0; index < 200; index += 1) { const receipt = await provider.rpc("eth_getTransactionReceipt", [hash]); if (receipt) return receipt; await new Promise(resolve => setTimeout(resolve, 25)); }
    throw new Error("transaction receipt timeout");
  }
  assert.equal((await send(OFFICIAL.weth, "0xd0e30db0", amountIn)).status, "0x1");
  assert.equal((await send(OFFICIAL.weth, `0x095ea7b3${addressWord(OFFICIAL.router)}${word(amountIn)}`)).status, "0x1");
  const fundedSnapshot = await provider.rpc("evm_snapshot");

  function inputsFor(evidence, { maxInput = amountIn, authorizedRecipient = actor } = {}) {
    const token = address => ({ assetType: "TOKEN", address }); const scope = { type: "AUTHORIZING_SUBJECT" };
    const manifest = { ...treasuryManifest(), authorizationId: "auth.ethereum.uniswap-v3.exact-input-single", chainScope: { type: "EVM_CHAIN_ID", chainId: 1 }, subject: actor, rootTargetScope: { mode: "ONLY", targets: [OFFICIAL.router] }, recipientScope: { mode: "ONLY", recipients: [authorizedRecipient] }, assetOutflowScope: { mode: "CLOSED", accountScope: scope, allowedAssets: [token(OFFICIAL.weth)] }, approvalPolicy: { mode: "CLOSED_SET", approvals: [{ owner: actor, asset: token(OFFICIAL.weth), spender: OFFICIAL.router, maxRawAmount: amountIn }] }, allowanceChangePolicy: { rules: [{ type: "FORBID_INCREASE", owner: actor, asset: token(OFFICIAL.weth), spender: OFFICIAL.router }, { type: "MAX_FINAL_ALLOWANCE", owner: actor, asset: token(OFFICIAL.weth), spender: OFFICIAL.router, rawAmount: "0" }, { type: "REQUIRE_ZERO_POST_ALLOWANCE", owner: actor, asset: token(OFFICIAL.weth), spender: OFFICIAL.router }] }, constraints: [{ type: "MAX_ASSET_OUTFLOW", accountScope: scope, asset: token(OFFICIAL.weth), rawAmount: maxInput }, { type: "MIN_ASSET_INFLOW", accountScope: scope, asset: token(OFFICIAL.usdc), rawAmount: "1" }], validity: { validAfter: forkBlock.timestamp, validUntil: (BigInt(forkBlock.timestamp) + 10000n).toString() } };
    const semanticRegistry = { registryType: "xguard-semantic-profile-registry-v0.1", registryVersion: "0.1.0", entries: [{ chainId: 1, target: OFFICIAL.router, runtimeCodeHash: identity.router.codeHash, profile: "SWAP_EXACT_IN_V01", adapterId: "org.xguard.profile.swap-exact-in-v3", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" }] };
    return { manifest, proposedExecution: evidence.execution, semanticRegistry, evaluationContext: { chainId: 1, subject: actor, evaluatedAtUnixSeconds: evidence.base.post.block.timestamp }, sequenceIdentifier: "official-fork-1" };
  }
  const policyFor = evidence => ({ provider, expectedTransactionHash: evidence.base.transactionHash, expectedBlockHash: evidence.base.post.block.hash });

  const positive = await collectOfficialSwap({ provider, actor, amountIn, identity });
  const positiveInputs = inputsFor(positive);
  const positiveEvaluation = await evaluateOfficialSwap({ evidence: positive, inputs: positiveInputs, trustedIdentity: identity, observationPolicy: policyFor(positive) });
  assert.equal(positiveEvaluation.decision, "PASS", JSON.stringify(positiveEvaluation));
  assert.equal(positiveEvaluation.differential.result, "MATCH");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const proof = await createOfficialForkProof({ evidence: positive, inputs: positiveInputs, trustedIdentity: identity, observationPolicy: policyFor(positive), issuerId: "official-fork-test-issuer", privateKey });
  const proofOptions = { trustedIssuers: new Map([["official-fork-test-issuer", publicKey]]), trustedIdentity: identity, observationPolicy: policyFor(positive), expectedManifestFingerprint: fingerprint(positiveInputs.manifest), expectedExecutionFingerprint: fingerprint(positiveInputs.proposedExecution), expectedRegistryFingerprint: fingerprint(positiveInputs.semanticRegistry), verificationTimeUnixSeconds: positive.base.post.block.timestamp };
  assert.equal((await verifyOfficialForkProof(proof, proofOptions)).status, "VALID");

  await t.test("real execution can violate an over-limit authorization", async () => {
    const evaluation = await evaluateOfficialSwap({ evidence: positive, inputs: inputsFor(positive, { maxInput: (BigInt(amountIn) - 1n).toString() }), trustedIdentity: identity, observationPolicy: policyFor(positive) });
    assert.equal(evaluation.differential.result, "MATCH"); assert.equal(evaluation.decision, "VIOLATION");
  });
  await t.test("evidence and identity mutations fail closed", async () => {
    const changed = structuredClone(positive); changed.base.post.outputBalance = "1";
    assert.equal((await evaluateOfficialSwap({ evidence: changed, inputs: positiveInputs, trustedIdentity: identity, observationPolicy: policyFor(positive) })).decision, "UNDETERMINED");
    const wrongIdentity = structuredClone(identity); wrongIdentity.router.codeHash = `0x${"12".repeat(32)}`;
    assert.equal((await evaluateOfficialSwap({ evidence: positive, inputs: positiveInputs, trustedIdentity: wrongIdentity, observationPolicy: policyFor(positive) })).decision, "UNDETERMINED");
    const substituted = structuredClone(proof); substituted.body.evidence.base.request.recipient = other;
    assert.equal((await verifyOfficialForkProof(substituted, proofOptions)).status, "INVALID");
    const cases = [
      copy => { copy.base.post.block.number = "999"; }, copy => { copy.base.post.block.hash = `0x${"34".repeat(32)}`; },
      copy => { copy.base.request.target = other; }, copy => { copy.identity.selectedPool.address = other; },
      copy => { copy.base.request.inputToken = OFFICIAL.usdc; }, copy => { copy.base.request.data = "0x414bf389"; },
      copy => { copy.base.request.sender = other; }, copy => { copy.base.request.recipient = other; },
      copy => { copy.execution.calls[0].data = copy.execution.calls[0].data.replace(word(amountIn), word(BigInt(amountIn) + 1n)); },
      copy => { copy.traceSummary.topReturnData = `0x${word(1)}`; }
    ];
    for (const mutate of cases) { const copy = structuredClone(positive); mutate(copy); assert.equal((await evaluateOfficialSwap({ evidence: copy, inputs: positiveInputs, trustedIdentity: identity, observationPolicy: policyFor(positive) })).decision, "UNDETERMINED"); }
  });
  const decodedPositive = decodeV3ExactInputSingle(positive.execution.calls[0].data);
  const report = { fork: forkBlock, identity, transaction: { amountIn, recipient: actor, deadline: decodedPositive.deadline, amountOutMinimum: positive.amountOutMinimum, hash: positive.base.transactionHash, status: positive.base.receipt.status, gasUsed: BigInt(positive.base.receipt.gasUsed).toString() }, effects: positiveEvaluation.differential.observed, balances: { wethBefore: positive.base.pre.inputBalance, wethAfter: positive.base.post.inputBalance, usdcBefore: positive.base.pre.outputBalance, usdcAfter: positive.base.post.outputBalance, allowanceBefore: positive.base.pre.allowance, allowanceAfter: positive.base.post.allowance }, blocks: { pre: positive.base.pre.block, post: positive.base.post.block }, differential: positiveEvaluation.differential, containment: positiveEvaluation.decision, proof: "VALID" };
  console.log(`OFFICIAL_FORK_ACCEPTANCE_JSON=${JSON.stringify(report)}`);
  assert.equal(await provider.rpc("evm_revert", [fundedSnapshot]), true);

  await t.test("wrong recipient executes but authorization is VIOLATION", async () => {
    const snapshot = await provider.rpc("evm_snapshot");
    try {
      const evidence = await collectOfficialSwap({ provider, actor, recipient: other, amountIn, identity });
      const evaluated = await evaluateOfficialSwap({ evidence, inputs: inputsFor(evidence), trustedIdentity: identity, observationPolicy: policyFor(evidence) });
      assert.equal(evidence.base.receipt.status, "0x1"); assert.equal(evaluated.differential.result, "MATCH"); assert.equal(evaluated.decision, "VIOLATION");
    } finally { assert.equal(await provider.rpc("evm_revert", [snapshot]), true); }
  });
  await t.test("wrong target can execute calldata but cannot use official profile", async () => {
    const snapshot = await provider.rpc("evm_snapshot");
    try {
      const evidence = await collectOfficialSwap({ provider, actor, target: other, amountIn, identity });
      assert.equal(evidence.base.receipt.status, "0x1");
      const evaluated = await evaluateOfficialSwap({ evidence, inputs: inputsFor(evidence), trustedIdentity: identity, observationPolicy: policyFor(evidence) });
      assert.equal(evaluated.decision, "UNDETERMINED");
    } finally { assert.equal(await provider.rpc("evm_revert", [snapshot]), true); }
  });
  for (const [name, config] of [["impossible minOut", { amountOutMinimum: ((BigInt(positive.quote) * 2n)).toString() }], ["expired deadline", { deadline: (BigInt((await provider.block()).timestamp) - 1n).toString(), amountOutMinimum: "1" }]]) await t.test(`${name} reverts and rolls back`, async () => {
    const snapshot = await provider.rpc("evm_snapshot");
    try {
      const evidence = await collectOfficialSwap({ provider, actor, amountIn, identity, ...config });
      assert.equal(evidence.base.receipt.status, "0x0");
      assert.equal(evidence.base.pre.inputBalance, evidence.base.post.inputBalance); assert.equal(evidence.base.pre.outputBalance, evidence.base.post.outputBalance); assert.equal(evidence.base.pre.allowance, evidence.base.post.allowance);
      const evaluated = await evaluateOfficialSwap({ evidence, inputs: inputsFor(evidence), trustedIdentity: identity, observationPolicy: policyFor(evidence) });
      assert.equal(evaluated.decision, "UNDETERMINED"); assert.equal(evaluated.differential.result, "INCOMPLETE");
    } finally { assert.equal(await provider.rpc("evm_revert", [snapshot]), true); }
  });
});

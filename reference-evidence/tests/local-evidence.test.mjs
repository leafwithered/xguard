import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { startAnvil, encodeV3ExactInputSingle, JsonRpcEvmEvidenceProvider, toReferenceEvidence, compareDifferential, sha256 } from "../src/provider.mjs";
import { decodeV3ExactInputSingle } from "../../reference-adapters/src/abi.mjs";
import { generateKeyPairSync, sign } from "node:crypto";
import { signedBytes } from "../../reference-trust/src/model.mjs";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { treasuryManifest } from "../../reference-adapters/examples/fixtures.mjs";
import { rawEvidenceFingerprint } from "../src/model.mjs";
import { evaluateObservedExecution, createObservedProof, verifyObservedProof, compareGraphWithObservations } from "../src/verification.mjs";

const ROOT = new URL("../", import.meta.url);
const artifact = async (name) => JSON.parse(await readFile(new URL(`out/LocalV3Fixture.sol/${name}.json`, ROOT), "utf8"));
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const addr = (value) => value.slice(2).padStart(64, "0");

test("real local Anvil evidence is complete and differentially matches", async (t) => {
  const anvil = await startAnvil();
  t.after(() => anvil.stop());
  await anvil.ready;
  const provider = new JsonRpcEvmEvidenceProvider({ rpcUrl: anvil.url });
  const rpc = (method, params = []) => provider.rpc(method, params);
  await rpc("anvil_setBlockTimestampInterval", [1]);
  const [sender, other] = await rpc("eth_accounts");
  const tokenArtifact = await artifact("LocalToken");
  const routerArtifact = await artifact("LocalV3Router");
  async function tx(to, data) {
    const hash = await rpc("eth_sendTransaction", [{ from: sender, ...(to ? { to } : {}), data }]);
    for (let i = 0; i < 100; i += 1) { const receipt = await rpc("eth_getTransactionReceipt", [hash]); if (receipt) return receipt; await new Promise((r) => setTimeout(r, 10)); }
    throw new Error("receipt timeout");
  }
  const tokenInReceipt = await tx(null, tokenArtifact.bytecode.object);
  const tokenIn = tokenInReceipt.contractAddress;
  const tokenOutReceipt = await tx(null, tokenArtifact.bytecode.object);
  const tokenOut = tokenOutReceipt.contractAddress;
  const routerReceipt = await tx(null, routerArtifact.bytecode.object);
  const router = routerReceipt.contractAddress;
  const mint = "0x40c10f19";
  const approve = "0x095ea7b3";
  await tx(tokenIn, `${mint}${addr(sender)}${word(10000)}`);
  await tx(tokenOut, `${mint}${addr(router)}${word(20000)}`);
  await tx(tokenIn, `${approve}${addr(router)}${word((1n << 256n) - 1n)}`);
  assert.equal((await tx(router, `0xe470d5cf${addr(tokenIn)}${addr(tokenOut)}`)).status, "0x1");
  const snapshot = await rpc("evm_snapshot");
  const data = encodeV3ExactInputSingle({ tokenIn, tokenOut, recipient: sender, amountIn: "1000", amountOutMinimum: "1500" });
  const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 31337, subject: sender, action: "SWAP", rootCallId: "call-000", calls: [{ callId: "call-000", parentCallId: null, order: 0, to: router, value: "0", data, callType: "CALL" }] };
  const bundle = await provider.collect({ chainId: 31337, sender, target: router, data, inputToken: tokenIn, outputToken: tokenOut, recipient: sender, allowanceSpender: router });
  const trustedProfile = { profile: "LOCAL_V3_FIXTURE_V1", chainId: 31337, target: router, inputToken: tokenIn, outputToken: tokenOut, routerCodeFingerprint: sha256(routerArtifact.deployedBytecode.object), inputCodeFingerprint: sha256(tokenArtifact.deployedBytecode.object), outputCodeFingerprint: sha256(tokenArtifact.deployedBytecode.object) };
  const derived = toReferenceEvidence(bundle, execution, trustedProfile);
  assert.equal(bundle.receipt.status, "0x1");
  assert.equal(derived.status, "COMPLETE");
  assert.equal(bundle.pre.inputBalance, "10000");
  assert.equal(bundle.post.inputBalance, "9000");
  assert.equal(bundle.post.outputBalance, "2000");
  assert.equal(compareDifferential({ decoded: decodeV3ExactInputSingle(data), evidenceResult: derived, authorizedRecipient: sender, authorizedTarget: router, expectedAmountIn: "1000" }).result, "MATCH");
  const token = (address) => ({ assetType: "TOKEN", address });
  const scope = { type: "AUTHORIZING_SUBJECT" };
  const manifest = { ...treasuryManifest(), authorizationId: "auth.local.evidence", chainScope: { type: "EVM_CHAIN_ID", chainId: 31337 }, subject: sender, rootTargetScope: { mode: "ONLY", targets: [router] }, recipientScope: { mode: "ONLY", recipients: [sender] }, assetOutflowScope: { mode: "CLOSED", accountScope: scope, allowedAssets: [token(tokenIn)] }, approvalPolicy: { mode: "CLOSED_SET", approvals: [{ owner: sender, asset: token(tokenIn), spender: router, maxRawAmount: ((1n << 256n) - 1n).toString() }] }, allowanceChangePolicy: { rules: [{ type: "FORBID_INCREASE", owner: sender, asset: token(tokenIn), spender: router }] }, constraints: [{ type: "MAX_ASSET_OUTFLOW", accountScope: scope, asset: token(tokenIn), rawAmount: "1000" }, { type: "MIN_ASSET_INFLOW", accountScope: scope, asset: token(tokenOut), rawAmount: "1500" }] };
  const semanticRegistry = { registryType: "xguard-semantic-profile-registry-v0.1", registryVersion: "0.1.0", entries: [{ chainId: 31337, target: router, runtimeCodeHash: bundle.pre.targetCodeHash, profile: "SWAP_EXACT_IN_V01", adapterId: "org.xguard.profile.swap-exact-in-v3", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" }] };
  manifest.validity = { validAfter: "1700000000", validUntil: "1700001000" };
  const inputs = { manifest, proposedExecution: execution, semanticRegistry, evaluationContext: { chainId: 31337, subject: sender, evaluatedAtUnixSeconds: bundle.post.block.timestamp }, sequenceIdentifier: "local-1" };
  const observationPolicy = { provider, expectedTransactionHash: bundle.transactionHash, expectedBlockHash: bundle.post.block.hash };
  const args = { raw: bundle, inputs, trustedProfile, observationPolicy };
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const proof = await createObservedProof({ ...args, issuerId: "local-test-issuer", privateKey });
  const verificationOptions = { trustedIssuers: new Map([["local-test-issuer", publicKey]]), trustedProfile, observationPolicy, expectedManifestFingerprint: fingerprint(manifest), expectedExecutionFingerprint: fingerprint(execution), expectedRegistryFingerprint: fingerprint(semanticRegistry), verificationTimeUnixSeconds: bundle.post.block.timestamp };
  await t.test("observed PASS proof independently rebuilds and verifies", async () => {
    const result = await verifyObservedProof(proof, verificationOptions);
    assert.equal(result.status, "VALID", JSON.stringify(result));
    assert.equal(result.differential.result, "MATCH");
    assert.equal(result.executionDisposition, "OBSERVATION_ONLY");
  });
  await t.test("canonical raw fingerprint ignores only collection time", () => {
    const copy = structuredClone(bundle); copy.provider.collectedAtUnixMilliseconds += 100;
    assert.equal(rawEvidenceFingerprint(copy), rawEvidenceFingerprint(bundle));
  });
  const mutations = [
    ["chain", p => p.body.raw.request.chainId++],
    ["block number", p => p.body.raw.post.block.number = "999"],
    ["block hash", p => p.body.raw.post.block.hash = `0x${"12".repeat(32)}`],
    ["calldata", p => p.body.raw.request.data = "0x12345678"],
    ["target", p => p.body.raw.request.target = other],
    ["sender", p => p.body.raw.request.sender = other],
    ["token", p => p.body.raw.request.inputToken = tokenOut],
    ["balance", p => p.body.raw.post.inputBalance = "0"],
    ["allowance", p => p.body.raw.post.allowance = "0"],
    ["code hash", p => p.body.raw.post.targetCodeHash = `0x${"12".repeat(32)}`],
    ["fingerprint", p => p.body.rawFingerprint = `sha256:${"12".repeat(32)}`],
    ["issuer", p => p.body.issuerId = "unknown-issuer"],
    ["signature", p => p.signature = Buffer.alloc(64).toString("base64url")],
    ["supplied graph", p => p.body.proof.proofBody.derivedArtifacts.consequenceGraph.nodes[0].rawAmount = "0"],
    ["manifest", p => p.body.proof.proofBody.sourceInputs.manifest.subject = other]
  ];
  for (const [name, mutate] of mutations) await t.test(`evidence substitution blocked: ${name}`, async () => {
    const copy = structuredClone(proof); mutate(copy);
    assert.equal((await verifyObservedProof(copy, verificationOptions)).status, "INVALID");
  });
  for (const field of ["inputBalance", "outputBalance", "allowance"]) await t.test(`independent RPC detects fabricated ${field}`, async () => {
    const copy = structuredClone(bundle); copy.post[field] = "1";
    assert.equal((await evaluateObservedExecution({ ...args, raw: copy })).decision, "UNDETERMINED");
  });
  await t.test("trusted issuer cannot sign fabricated state into VALID", async () => {
    const copy = structuredClone(proof); copy.body.raw.post.outputBalance = "2100";
    copy.body.rawFingerprint = rawEvidenceFingerprint(copy.body.raw);
    copy.signature = sign(null, signedBytes("EFFECTBIND_LOCAL_EVM_PROOF_V1", copy.body), privateKey).toString("base64url");
    assert.equal((await verifyObservedProof(copy, verificationOptions)).status, "INVALID");
  });
  await t.test("proof cannot replace externally pinned authorization", async () => {
    assert.equal((await verifyObservedProof(proof, { ...verificationOptions, expectedManifestFingerprint: fingerprint({ different: true }) })).status, "INVALID");
  });
  await t.test("evaluation time cannot predate actual execution", async () => {
    const changed = structuredClone(inputs); changed.evaluationContext.evaluatedAtUnixSeconds = "200";
    assert.equal((await evaluateObservedExecution({ ...args, inputs: changed })).decision, "UNDETERMINED");
  });
  await t.test("expired authorization proof is not VALID", async () => {
    assert.equal((await verifyObservedProof(proof, { ...verificationOptions, verificationTimeUnixSeconds: "1700001001" })).status, "INVALID");
  });
  await t.test("unknown registry target fails closed", async () => {
    assert.equal((await evaluateObservedExecution({ ...args, inputs: { ...inputs, semanticRegistry: { ...semanticRegistry, entries: [] } } })).decision, "UNDETERMINED");
  });
  await t.test("stale registry code identity fails closed", async () => {
    const changed = structuredClone(inputs); changed.semanticRegistry.entries[0].runtimeCodeHash = `0x${"12".repeat(32)}`;
    assert.equal((await evaluateObservedExecution({ ...args, inputs: changed })).decision, "UNDETERMINED");
  });
  await t.test("unknown profile never gets complete coverage", async () => assert.equal((await evaluateObservedExecution({ ...args, trustedProfile: null })).decision, "UNDETERMINED"));
  await t.test("wrong router code pin fails closed", async () => assert.equal((await evaluateObservedExecution({ ...args, trustedProfile: { ...trustedProfile, routerCodeFingerprint: "wrong" } })).decision, "UNDETERMINED"));
  await t.test("unknown token code fails closed", async () => assert.equal((await evaluateObservedExecution({ ...args, trustedProfile: { ...trustedProfile, inputCodeFingerprint: "wrong" } })).decision, "UNDETERMINED"));
  await t.test("missing observations fail closed", async () => { const copy = structuredClone(bundle); delete copy.post.allowance; assert.equal((await evaluateObservedExecution({ ...args, raw: copy })).decision, "UNDETERMINED"); });
  await t.test("partial coverage fails closed", async () => { const copy = structuredClone(bundle); copy.coverage = { status: "PARTIAL", unsupported: ["UNKNOWN_NESTED_CALL"] }; assert.equal((await evaluateObservedExecution({ ...args, raw: copy })).decision, "UNDETERMINED"); });
  await t.test("provider failure fails closed", async () => assert.equal((await evaluateObservedExecution({ ...args, observationPolicy: { ...observationPolicy, provider: { rpc: async () => { throw new Error("TIMEOUT"); } } } })).decision, "UNDETERMINED"));
  await t.test("differential compares graph rather than trusting supplied effects", async () => {
    const evaluated = await evaluateObservedExecution(args);
    const graph = structuredClone(evaluated.result.graph);
    graph.nodes.find(n => n.effectType === "ASSET_INFLOW").rawAmount = "999";
    assert.equal(compareGraphWithObservations(graph, bundle).result, "MISMATCH");
  });
  await t.test("freshness policy rejects stale observations", async () => {
    const snap = await rpc("evm_snapshot"); await rpc("evm_mine");
    assert.equal((await verifyObservedProof(proof, verificationOptions)).status, "INVALID");
    assert.equal(await rpc("evm_revert", [snap]), true);
  });
  assert.equal(await rpc("evm_revert", [snapshot]), true);
  for (const [name, amountIn, recipient, expected] of [["amount exceeds authority", "1001", sender, "VIOLATION"], ["wrong recipient", "1000", other, "VIOLATION"]]) await t.test(name, async () => {
    const snap = await rpc("evm_snapshot");
    try {
      const changedData = encodeV3ExactInputSingle({ tokenIn, tokenOut, recipient, amountIn, amountOutMinimum: "1500" });
      const changedExecution = structuredClone(execution); changedExecution.calls[0].data = changedData;
      const raw = await provider.collect({ chainId: 31337, sender, target: router, data: changedData, inputToken: tokenIn, outputToken: tokenOut, recipient, allowanceSpender: router });
      assert.equal(raw.receipt.status, "0x1");
      const evaluated = await evaluateObservedExecution({ raw, inputs: { ...inputs, proposedExecution: changedExecution, evaluationContext: { ...inputs.evaluationContext, evaluatedAtUnixSeconds: raw.post.block.timestamp } }, trustedProfile, observationPolicy: { provider, expectedTransactionHash: raw.transactionHash, expectedBlockHash: raw.post.block.hash } });
      assert.equal(evaluated.decision, expected, JSON.stringify(evaluated));
      assert.equal(evaluated.differential.result, "MATCH");
    } finally { assert.equal(await rpc("evm_revert", [snap]), true); }
  });
  for (const [name, changedData] of [["unsupported selector", "0x12345678"], ["actual reverted swap", encodeV3ExactInputSingle({ tokenIn, tokenOut, recipient: sender, amountIn: "1000", amountOutMinimum: "3000" })]]) await t.test(name, async () => {
    const snap = await rpc("evm_snapshot");
    try {
      const changedExecution = structuredClone(execution); changedExecution.calls[0].data = changedData;
      const raw = await provider.collect({ chainId: 31337, sender, target: router, data: changedData, inputToken: tokenIn, outputToken: tokenOut, recipient: sender, allowanceSpender: router });
      assert.equal(raw.receipt.status, "0x0");
      const evaluated = await evaluateObservedExecution({ raw, inputs: { ...inputs, proposedExecution: changedExecution, evaluationContext: { ...inputs.evaluationContext, evaluatedAtUnixSeconds: raw.post.block.timestamp } }, trustedProfile, observationPolicy: { provider, expectedTransactionHash: raw.transactionHash, expectedBlockHash: raw.post.block.hash } });
      assert.equal(evaluated.decision, "UNDETERMINED");
      assert.equal(evaluated.differential.result, "INCOMPLETE");
    } finally { assert.equal(await rpc("evm_revert", [snap]), true); }
  });
  await t.test("finite allowance consumption is observed and reconstructed", async () => {
    const snap = await rpc("evm_snapshot");
    try {
      await tx(tokenIn, `${approve}${addr(router)}${word(1000)}`);
      const raw = await provider.collect({ chainId: 31337, sender, target: router, data, inputToken: tokenIn, outputToken: tokenOut, recipient: sender, allowanceSpender: router });
      const evaluated = await evaluateObservedExecution({ raw, inputs: { ...inputs, evaluationContext: { ...inputs.evaluationContext, evaluatedAtUnixSeconds: raw.post.block.timestamp } }, trustedProfile, observationPolicy: { provider, expectedTransactionHash: raw.transactionHash, expectedBlockHash: raw.post.block.hash } });
      assert.equal(evaluated.decision, "PASS");
      assert.equal(raw.pre.allowance, "1000"); assert.equal(raw.post.allowance, "0");
      assert.equal(evaluated.result.graph.nodes.find(n => n.effectType === "ALLOWANCE_CHANGE").delta.rawAmount, "1000");
    } finally { assert.equal(await rpc("evm_revert", [snap]), true); }
  });
});

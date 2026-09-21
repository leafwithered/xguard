import { sign, verify } from "node:crypto";
import { fingerprint, canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder } from "../../reference-adapters/src/builder.mjs";
import { decodeV3ExactInputSingle, encodeStaticCall } from "../../reference-adapters/src/abi.mjs";
import { generateAuthorizationProof } from "../../reference-proof/src/generator.mjs";
import { verifyAuthorizationProof } from "../../reference-verifier/src/verifier.mjs";
import { signedBytes } from "../../reference-trust/src/model.mjs";
import { verifyObservedBundle } from "./verification.mjs";
import { encodeV3ExactInputSingle, sha256, toReferenceEvidence } from "./provider.mjs";

export const OFFICIAL_PROFILE_ID = "ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1";
export const OFFICIAL = Object.freeze({
  chainId: 1,
  router: "0xe592427a0aece92de3edee1f18e0157c05861564",
  factory: "0x1f98431c8ad98523631ae4a59f267346ea31f984",
  weth: "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
  usdc: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
  source: {
    peripheryCommit: "0682387198a24c7cd63566a2c58398533860a5d1",
    coreCommit: "d0831dc6b8a318df3872b6d68f6de135c9f3ec29",
    sha256: { deploys: "7daa52b28d2fc15eb5888a86b5261604a7d32cb43113cde8ca8ea1516d24b8de", swapRouter: "294862900a81290434058b9e777aca7f9db6efc56979ce760fcdbfc82aa32144", interface: "2a20983cecf24e172b51877b60efb052956b8e1ddcaa2fdebf3f54bbf1f5d92e", factory: "a9b78256f8a0ea95d464c96995015103e9681d0e1a144ab4e947d3de8715a38e", pool: "d515775b7f3ffe921dd70aca86b8bad16280fa4c122425d82b4dbea4dc564a7a" },
    deployment: "https://github.com/Uniswap/v3-periphery/blob/0682387198a24c7cd63566a2c58398533860a5d1/deploys.md",
    router: "https://github.com/Uniswap/v3-periphery/blob/0682387198a24c7cd63566a2c58398533860a5d1/contracts/SwapRouter.sol",
    interface: "https://github.com/Uniswap/v3-periphery/blob/0682387198a24c7cd63566a2c58398533860a5d1/contracts/interfaces/ISwapRouter.sol",
    factory: "https://github.com/Uniswap/v3-core/blob/d0831dc6b8a318df3872b6d68f6de135c9f3ec29/contracts/UniswapV3Factory.sol",
    pool: "https://github.com/Uniswap/v3-core/blob/d0831dc6b8a318df3872b6d68f6de135c9f3ec29/contracts/UniswapV3Pool.sol"
  }
});
const ZEPPELINOS_IMPLEMENTATION_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";

const DOMAIN = "EFFECTBIND_OFFICIAL_UNISWAP_V3_FORK_PROOF_V1";
const ZERO = `0x${"0".repeat(40)}`;
const addressWord = value => value.slice(2).padStart(64, "0");
const uintWord = value => BigInt(value).toString(16).padStart(64, "0");
const decodeAddress = value => `0x${value.slice(-40)}`;
const decodeUint = value => BigInt(value).toString();
const same = (a, b) => canonicalJSONString(a) === canonicalJSONString(b);

async function codeIdentity(provider, address, blockTag) {
  const code = await provider.rpc("eth_getCode", [address, blockTag]);
  if (code === "0x") throw new Error(`EMPTY_CODE:${address}`);
  return { address, codeHash: await provider.rpc("web3_sha3", [code]), codeFingerprint: sha256(code) };
}

async function call(provider, to, data, blockTag) {
  return provider.rpc("eth_call", [{ to, data }, blockTag]);
}

export async function inspectOfficialUniswapProfile(provider, blockTag = "latest") {
  if (Number(BigInt(await provider.rpc("eth_chainId"))) !== OFFICIAL.chainId) throw new Error("OFFICIAL_PROFILE_WRONG_CHAIN");
  const observationBlock = await provider.block(blockTag);
  const router = await codeIdentity(provider, OFFICIAL.router, blockTag);
  const factoryAddress = decodeAddress(await call(provider, OFFICIAL.router, "0xc45a0155", blockTag));
  const wethAddress = decodeAddress(await call(provider, OFFICIAL.router, "0x4aa4a4fc", blockTag));
  if (factoryAddress !== OFFICIAL.factory || wethAddress !== OFFICIAL.weth) throw new Error("ROUTER_IMMUTABLE_BINDING_MISMATCH");
  const [factory, weth, usdcProxy] = await Promise.all([
    codeIdentity(provider, OFFICIAL.factory, blockTag), codeIdentity(provider, OFFICIAL.weth, blockTag), codeIdentity(provider, OFFICIAL.usdc, blockTag)
  ]);
  const usdcImplementationWord = await provider.rpc("eth_getStorageAt", [OFFICIAL.usdc, ZEPPELINOS_IMPLEMENTATION_SLOT, blockTag]);
  const usdcImplementationAddress = decodeAddress(usdcImplementationWord);
  if (usdcImplementationAddress === ZERO) throw new Error("USDC_IMPLEMENTATION_UNAVAILABLE");
  const usdcImplementation = await codeIdentity(provider, usdcImplementationAddress, blockTag);
  const usdc = { ...usdcProxy, proxyImplementationSlot: ZEPPELINOS_IMPLEMENTATION_SLOT, implementation: usdcImplementation };
  const pools = [];
  for (const fee of [500, 3000, 10000]) {
    const data = encodeStaticCall("0x1698ee82", [OFFICIAL.weth, OFFICIAL.usdc, String(fee)], ["address", "address", "uint24"]);
    const address = decodeAddress(await call(provider, OFFICIAL.factory, data, blockTag));
    if (address === ZERO) { pools.push({ fee, address, usable: false, reason: "NOT_DEPLOYED" }); continue; }
    const identity = await codeIdentity(provider, address, blockTag);
    const [poolFactory, token0, token1, observedFee, liquidity] = await Promise.all([
      call(provider, address, "0xc45a0155", blockTag).then(decodeAddress), call(provider, address, "0x0dfe1681", blockTag).then(decodeAddress),
      call(provider, address, "0xd21220a7", blockTag).then(decodeAddress), call(provider, address, "0xddca3f43", blockTag).then(decodeUint),
      call(provider, address, "0x1a686502", blockTag).then(decodeUint)
    ]);
    const pair = new Set([token0, token1]);
    const usable = poolFactory === OFFICIAL.factory && pair.has(OFFICIAL.weth) && pair.has(OFFICIAL.usdc) && observedFee === String(fee) && BigInt(liquidity) > 0n;
    pools.push({ fee, ...identity, factory: poolFactory, token0, token1, observedFee, liquidity, usable });
  }
  const selected = pools.filter(item => item.usable).sort((a, b) => BigInt(a.liquidity) > BigInt(b.liquidity) ? -1 : 1)[0];
  if (!selected) throw new Error("NO_USABLE_WETH_USDC_POOL");
  return { profileId: OFFICIAL_PROFILE_ID, source: OFFICIAL.source, chainId: 1, observationBlock, router: { ...router, factory: factoryAddress, weth9: wethAddress }, factory, weth, usdc, discoveredPools: pools, selectedPool: selected };
}

function flattenTrace(trace, output = []) {
  output.push({ type: trace.type ?? "CALL", from: trace.from, to: trace.to, input: trace.input, output: trace.output ?? "0x", error: trace.error ?? null, gasUsed: trace.gasUsed ?? null });
  for (const child of trace.calls ?? []) flattenTrace(child, output);
  return output;
}

async function observeTraceSummary(provider, transactionHash, identity) {
  let trace = null;
  try { trace = await provider.rpc("debug_traceTransaction", [transactionHash, { tracer: "callTracer" }]); } catch { /* incomplete below */ }
  const calls = trace ? flattenTrace(trace) : [];
  return {
    status: trace && calls[0]?.to === OFFICIAL.router && calls.some(item => item.to === identity.selectedPool.address) ? "COMPLETE" : "INCOMPLETE",
    topTarget: calls[0]?.to ?? null, poolObserved: calls.some(item => item.to === identity.selectedPool.address),
    wethObserved: calls.some(item => item.to === OFFICIAL.weth), usdcObserved: calls.some(item => item.to === OFFICIAL.usdc),
    callCommitment: fingerprint(calls), topReturnData: trace?.output ?? null
  };
}

export async function collectOfficialSwap({ provider, actor, recipient = actor, target = OFFICIAL.router, amountIn = "10000000000000000", amountOutMinimum = null, deadline = null, identity }) {
  const latest = await provider.block();
  const actualDeadline = deadline ?? (BigInt(latest.timestamp) + 1000n).toString();
  const quoteData = encodeV3ExactInputSingle({ tokenIn: OFFICIAL.weth, tokenOut: OFFICIAL.usdc, fee: String(identity.selectedPool.fee), recipient, deadline: actualDeadline, amountIn, amountOutMinimum: "1" });
  let quote = null;
  try { quote = decodeUint(await provider.rpc("eth_call", [{ from: actor, to: OFFICIAL.router, data: quoteData }, "latest"])); } catch { /* actual reverted cases may not quote */ }
  const minimum = amountOutMinimum ?? (BigInt(quote) * 99n / 100n).toString();
  const data = encodeV3ExactInputSingle({ tokenIn: OFFICIAL.weth, tokenOut: OFFICIAL.usdc, fee: String(identity.selectedPool.fee), recipient, deadline: actualDeadline, amountIn, amountOutMinimum: minimum });
  const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 1, subject: actor, action: "SWAP", rootCallId: "call-000", calls: [{ callId: "call-000", parentCallId: null, order: 0, to: target, value: "0", data, callType: "CALL" }] };
  const base = await provider.collect({ chainId: 1, sender: actor, target, data, inputToken: OFFICIAL.weth, outputToken: OFFICIAL.usdc, recipient, allowanceSpender: OFFICIAL.router });
  const traceSummary = await observeTraceSummary(provider, base.transactionHash, identity);
  return { evidenceType: "effectbind-official-uniswap-v3-fork-evidence-v1", profileId: OFFICIAL_PROFILE_ID, identity, quote, amountOutMinimum: minimum, execution, base, traceSummary };
}

export function officialTrustedProfile(evidence) {
  const i = evidence.identity;
  return { profile: OFFICIAL_PROFILE_ID, chainId: 1, target: OFFICIAL.router, inputToken: OFFICIAL.weth, outputToken: OFFICIAL.usdc, fee: i.selectedPool.fee, pool: i.selectedPool.address, routerCodeFingerprint: i.router.codeFingerprint, inputCodeFingerprint: i.weth.codeFingerprint, outputCodeFingerprint: i.usdc.codeFingerprint, identityFingerprint: fingerprint(i) };
}

export function compareOfficialDifferential(graph, evidence) {
  const { base, traceSummary, execution } = evidence;
  if (base.receipt.status !== "0x1" || base.coverage.status !== "COMPLETE" || traceSummary.status !== "COMPLETE" || !traceSummary.topReturnData) return { result: "INCOMPLETE", dimensions: { execution: "INCOMPLETE", trace: traceSummary.status, returnVsBalance: "INCOMPLETE" } };
  const decoded = decodeV3ExactInputSingle(execution.calls[0].data);
  const input = BigInt(base.pre.inputBalance) - BigInt(base.post.inputBalance);
  const output = BigInt(base.post.outputBalance) - BigInt(base.pre.outputBalance);
  const allowance = BigInt(base.pre.allowance) - BigInt(base.post.allowance);
  const returned = BigInt(traceSummary.topReturnData);
  const out = graph.nodes.filter(node => node.effectType === "ASSET_OUTFLOW");
  const inflow = graph.nodes.filter(node => node.effectType === "ASSET_INFLOW");
  const approvals = graph.nodes.filter(node => node.effectType === "ALLOWANCE_CHANGE");
  const dimensions = {
    target: execution.calls[0].to === OFFICIAL.router && traceSummary.topTarget === OFFICIAL.router ? "MATCH" : "MISMATCH",
    pool: traceSummary.poolObserved ? "MATCH" : "MISMATCH",
    input: input === BigInt(decoded.amountIn) && out.length === 1 && out[0].rawAmount === input.toString() && out[0].to === evidence.identity.selectedPool.address ? "MATCH" : "MISMATCH",
    output: output > 0n && inflow.length === 1 && inflow[0].rawAmount === output.toString() && inflow[0].from === evidence.identity.selectedPool.address ? "MATCH" : "MISMATCH",
    recipient: base.request.recipient === decoded.recipient && inflow[0]?.to === decoded.recipient ? "MATCH" : "MISMATCH",
    allowance: allowance === BigInt(decoded.amountIn) && base.post.allowance === "0" && approvals.length === 1 ? "MATCH" : "MISMATCH",
    returnVsBalance: returned === output ? "MATCH" : "MISMATCH",
    tokenTrace: traceSummary.wethObserved && traceSummary.usdcObserved ? "MATCH" : "MISMATCH"
  };
  return { result: Object.values(dimensions).every(value => value === "MATCH") ? "MATCH" : "MISMATCH", dimensions, observed: { input: input.toString(), output: output.toString(), allowance: allowance.toString(), returnedAmountOut: returned.toString() } };
}

export async function evaluateOfficialSwap({ evidence, inputs, trustedIdentity, observationPolicy }) {
  try {
    await verifyObservedBundle(evidence.base, observationPolicy);
    if (!same(evidence.identity, trustedIdentity) || evidence.identity.profileId !== OFFICIAL_PROFILE_ID) throw new Error("OFFICIAL_IDENTITY_MISMATCH");
    if (BigInt(trustedIdentity.observationBlock.number) > BigInt(evidence.base.pre.block.number)) throw new Error("FORK_ANCHOR_AFTER_EXECUTION");
    const blockTag = `0x${BigInt(trustedIdentity.observationBlock.number).toString(16)}`;
    const observedIdentity = await inspectOfficialUniswapProfile(observationPolicy.provider, blockTag);
    if (!same(observedIdentity, trustedIdentity)) throw new Error("PROTOCOL_IDENTITY_REOBSERVATION_MISMATCH");
    const observedTrace = await observeTraceSummary(observationPolicy.provider, evidence.base.transactionHash, trustedIdentity);
    if (!same(observedTrace, evidence.traceSummary)) throw new Error("TRACE_REOBSERVATION_MISMATCH");
    if (inputs.evaluationContext.evaluatedAtUnixSeconds !== evidence.base.post.block.timestamp) throw new Error("EVALUATION_TIME_MISMATCH");
    const profile = officialTrustedProfile(evidence);
    const derived = toReferenceEvidence(evidence.base, inputs.proposedExecution, profile);
    const sources = { ...inputs, executionEvidence: derived.evidence };
    const result = evaluateAuthorization({ manifest: inputs.manifest, proposedExecution: inputs.proposedExecution, stateContext: derived.evidence, evaluationContext: inputs.evaluationContext, consequenceBuilder: new ReferenceEvmConsequenceBuilder(inputs.semanticRegistry.entries) });
    const differential = compareOfficialDifferential(result.graph, evidence);
    return { decision: differential.result === "MATCH" ? result.containment.semanticResult : "UNDETERMINED", differential, result, sources };
  } catch (error) { return { decision: "UNDETERMINED", differential: { result: "INCOMPLETE", reason: error.message } }; }
}

export async function createOfficialForkProof({ evidence, inputs, trustedIdentity, observationPolicy, issuerId, privateKey }) {
  const evaluated = await evaluateOfficialSwap({ evidence, inputs, trustedIdentity, observationPolicy });
  if (evaluated.decision !== "PASS" || evaluated.differential.result !== "MATCH") throw new Error(`NOT_ELIGIBLE:${evaluated.decision}`);
  const proof = generateAuthorizationProof(evaluated.sources);
  const body = { type: "effectbind-official-uniswap-v3-fork-proof-v1", issuerId, evidence, evidenceFingerprint: fingerprint(evidence), identityFingerprint: fingerprint(trustedIdentity), differential: evaluated.differential, proof };
  return { body, signature: sign(null, signedBytes(DOMAIN, body), privateKey).toString("base64url") };
}

export async function verifyOfficialForkProof(envelope, { trustedIssuers, trustedIdentity, observationPolicy, expectedManifestFingerprint, expectedExecutionFingerprint, expectedRegistryFingerprint, verificationTimeUnixSeconds }) {
  try {
    const { body, signature } = envelope; const key = trustedIssuers.get(body.issuerId);
    if (!key || !/^[A-Za-z0-9_-]{86}$/u.test(signature) || !verify(null, signedBytes(DOMAIN, body), key, Buffer.from(signature, "base64url"))) throw new Error("UNTRUSTED_ISSUER_OR_SIGNATURE");
    if (body.type !== "effectbind-official-uniswap-v3-fork-proof-v1" || body.evidenceFingerprint !== fingerprint(body.evidence) || body.identityFingerprint !== fingerprint(trustedIdentity)) throw new Error("ENVELOPE_BINDING_MISMATCH");
    const inputs = body.proof.proofBody.sourceInputs;
    if (fingerprint(inputs.manifest) !== expectedManifestFingerprint || fingerprint(inputs.proposedExecution) !== expectedExecutionFingerprint || fingerprint(inputs.semanticRegistry) !== expectedRegistryFingerprint) throw new Error("EXTERNAL_AUTHORITY_BINDING_MISMATCH");
    const evaluated = await evaluateOfficialSwap({ evidence: body.evidence, inputs, trustedIdentity, observationPolicy });
    if (evaluated.decision !== "PASS" || !same(evaluated.differential, body.differential) || !same(evaluated.sources.executionEvidence, inputs.executionEvidence)) throw new Error("INDEPENDENT_RECONSTRUCTION_MISMATCH");
    const proof = verifyAuthorizationProof(body.proof, { verificationTimeUnixSeconds });
    if (proof.status !== "VALID") throw new Error(proof.reasonCode);
    return { status: "VALID", decision: "PASS", differential: evaluated.differential, evidenceSignature: "VERIFIED" };
  } catch (error) { return { status: "INVALID", decision: "UNDETERMINED", reason: error.message }; }
}

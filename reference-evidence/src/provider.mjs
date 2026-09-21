import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { decodeV3ExactInputSingle, SELECTORS } from "../../reference-adapters/src/abi.mjs";
import { normalizeExecution } from "../../reference-adapters/src/model.mjs";
import { rawEvidenceFingerprint, validateRawEvidence } from "./model.mjs";
import { resolveTool } from "../../scripts/foundry-tools.mjs";

const BALANCE_OF = "0x70a08231";
const ALLOWANCE = "0xdd62ed3e";
const UINT256_MAX = (1n << 256n) - 1n;

function addressWord(address) {
  if (typeof address !== "string" || !/^0x[0-9a-f]{40}$/u.test(address)) throw new TypeError("address must be canonical lowercase hex");
  return address.slice(2).padStart(64, "0");
}

function uintWord(value) {
  const number = BigInt(value);
  if (number < 0n || number > UINT256_MAX) throw new RangeError("uint256 out of range");
  return number.toString(16).padStart(64, "0");
}

export function encodeV3ExactInputSingle({ tokenIn, tokenOut, fee = "3000", recipient, deadline = "4294967295", amountIn, amountOutMinimum, sqrtPriceLimitX96 = "0" }) {
  return `${SELECTORS.V3_EXACT_INPUT_SINGLE}${addressWord(tokenIn)}${addressWord(tokenOut)}${uintWord(fee)}${addressWord(recipient)}${uintWord(deadline)}${uintWord(amountIn)}${uintWord(amountOutMinimum)}${uintWord(sqrtPriceLimitX96)}`;
}

export function foundryTool(name) { return resolveTool(name); }

export function solcTool() { return resolveTool("solc"); }

export async function waitForRpc(url, timeoutMs = 10_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(url, { method: "POST", signal: AbortSignal.timeout(1000), headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }) });
      if (response.ok && typeof (await response.json()).result === "string") return;
    } catch { /* process is still starting */ }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`local EVM did not become ready at ${url}`);
}

export async function startAnvil({ port = 0, chainId = 31337, fork = null } = {}) {
  const executable = foundryTool("anvil");
  // Refuse occupied requested ports; never attach to an existing user's node.
  const probe = createServer();
  await new Promise((resolve, reject) => { probe.once("error", reject); probe.listen(port, "127.0.0.1", resolve); });
  port = probe.address().port;
  await new Promise(resolve => probe.close(resolve));
  const args = ["--silent", "--host", "127.0.0.1", "--port", String(port), "--chain-id", String(chainId)];
  if (fork) {
    if (!/^\d+$/u.test(fork.block) || !/^https?:\/\//u.test(fork.url)) throw new Error("fork requires an explicit URL and pinned decimal block");
    args.push("--fork-url", fork.url, "--fork-block-number", fork.block);
  } else args.push("--timestamp", "1700000000");
  const child = spawn(executable, args, { stdio: ["ignore", "ignore", "ignore"], windowsHide: true });
  const url = `http://127.0.0.1:${port}`;
  const failed = new Promise((_, reject) => { child.once("error", () => reject(new Error("Anvil spawn failed"))); child.once("exit", code => reject(new Error(`Anvil exited: ${code}`))); });
  return { child, url, ready: Promise.race([waitForRpc(url), failed]), stop: () => new Promise(resolve => { if (child.exitCode !== null) return resolve(); child.once("exit", resolve); child.kill(); }) };
}

export class JsonRpcEvmEvidenceProvider {
  constructor({ rpcUrl, sourceId = "LOCAL_ANVIL_JSON_RPC" } = {}) {
    const url = new URL(rpcUrl);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.username || url.password) throw new TypeError("Only explicit local loopback RPC is supported");
    this.rpcUrl = rpcUrl;
    this.sourceId = sourceId;
    this.nextId = 1;
  }

  async rpc(method, params = []) {
    const id=this.nextId++;
    const response = await fetch(this.rpcUrl, { method: "POST", signal: AbortSignal.timeout(10000), headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });
    if (!response.ok) throw new Error(`RPC_HTTP_${response.status}`);
    let body;try{body=await response.json();}catch{throw new Error("RPC_MALFORMED_JSON");}
    if(!body||typeof body!=="object"||Array.isArray(body)||body.jsonrpc!=="2.0"||body.id!==id||Object.hasOwn(body,"result")===Object.hasOwn(body,"error"))throw new Error("RPC_INVALID_ENVELOPE");
    if (body.error) {if(typeof body.error!=="object"||!Number.isInteger(body.error.code)||typeof body.error.message!=="string")throw new Error("RPC_INVALID_ERROR");throw new Error(`RPC_${body.error.code}:${body.error.message}`);}
    return body.result;
  }

  async block(tag = "latest") {
    const value = await this.rpc("eth_getBlockByNumber", [tag, false]);
    if(!value||typeof value!=="object"||!/^0x[0-9a-f]+$/.test(value.number)||!/^0x[0-9a-f]{64}$/.test(value.hash)||!/^0x[0-9a-f]{64}$/.test(value.parentHash)||!/^0x[0-9a-f]+$/.test(value.timestamp))throw new Error("RPC_INVALID_BLOCK");
    return { number: BigInt(value.number).toString(), hash: value.hash, parentHash: value.parentHash, timestamp: BigInt(value.timestamp).toString() };
  }

  async balance(token, account, blockTag) {
    const result = await this.rpc("eth_call", [{ to: token, data: `${BALANCE_OF}${addressWord(account)}` }, blockTag]);
    return BigInt(result).toString(10);
  }

  async allowance(token, owner, spender, blockTag) {
    const result = await this.rpc("eth_call", [{ to: token, data: `${ALLOWANCE}${addressWord(owner)}${addressWord(spender)}` }, blockTag]);
    return BigInt(result).toString(10);
  }

  async observe({ block, sender, target, inputToken, outputToken, recipient, allowanceSpender }) {
    const blockTag = `0x${BigInt(block.number).toString(16)}`;
    const code = await this.rpc("eth_getCode", [target, blockTag]);
    const codeHash = code === "0x" ? null : await this.rpc("web3_sha3", [code]);
    const [inputBalance, outputBalance, allowance, inputCode, outputCode] = await Promise.all([
      this.balance(inputToken, sender, blockTag),
      this.balance(outputToken, recipient, blockTag),
      this.allowance(inputToken, sender, allowanceSpender, blockTag),
      this.rpc("eth_getCode", [inputToken, blockTag]), this.rpc("eth_getCode", [outputToken, blockTag])
    ]);
    return { block, target, targetCode: code, targetCodeHash: codeHash, sender, inputToken, outputToken, recipient, allowanceSpender, inputBalance, outputBalance, allowance, inputCode, outputCode };
  }

  async collect({ chainId, sender, target, data, value = "0", inputToken, outputToken, recipient, allowanceSpender }) {
    const observedChainId = Number(BigInt(await this.rpc("eth_chainId", [])));
    if (observedChainId !== chainId) throw new Error(`CHAIN_ID_MISMATCH:${observedChainId}:${chainId}`);
    const preBlock = await this.block("latest");
    const pre = await this.observe({ block: preBlock, sender, target, inputToken, outputToken, recipient, allowanceSpender });
    // Explicit gas permits collecting reverted transactions, instead of losing
    // their receipt when the node's implicit estimateGas rejects the send.
    const transactionHash = await this.rpc("eth_sendTransaction", [{ from: sender, to: target, data, gas: "0x7a1200", value: `0x${BigInt(value).toString(16)}` }]);
    let receipt = null;
    for (let attempt = 0; attempt < 100 && receipt === null; attempt += 1) {
      receipt = await this.rpc("eth_getTransactionReceipt", [transactionHash]);
      if (receipt === null) await new Promise((resolve) => setTimeout(resolve, 20));
    }
    if (receipt === null) throw new Error("TRANSACTION_RECEIPT_TIMEOUT");
    const postBlock = await this.block("latest");
    const post = await this.observe({ block: postBlock, sender, target, inputToken, outputToken, recipient, allowanceSpender });
    const transaction = await this.rpc("eth_getTransactionByHash", [transactionHash]);
    return {
      evidenceType: "effectbind-evm-evidence-bundle-v1",
      provider: { id: this.sourceId, method: "JSON_RPC_LOCAL_ANVIL", collectedAtUnixMilliseconds: Date.now() },
      request: { chainId, sender, target, value, data, inputToken, outputToken, recipient, allowanceSpender },
      transactionHash, transaction, receipt, pre, post,
      coverage: { status: receipt.status === "0x1" ? "COMPLETE" : "PARTIAL", unsupported: receipt.status === "0x1" ? [] : ["EXECUTION_REVERTED"] }
    };
  }
}

function signedDelta(before, after) {
  const delta = BigInt(after) - BigInt(before);
  return { direction: delta < 0n ? "OUTFLOW" : "INFLOW", rawAmount: (delta < 0n ? -delta : delta).toString(10) };
}

export function toReferenceEvidence(bundle, execution, trustedProfile) {
  validateRawEvidence(bundle);
  const normalized = normalizeExecution(execution);
  const call = normalized.calls[0];
  const issues = [];
  if (!trustedProfile || !new Set(["LOCAL_V3_FIXTURE_V1", "ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1"]).has(trustedProfile.profile) || trustedProfile.chainId !== bundle.request.chainId || trustedProfile.target !== bundle.request.target || trustedProfile.inputToken !== bundle.request.inputToken || trustedProfile.outputToken !== bundle.request.outputToken || bundle.request.allowanceSpender !== bundle.request.target) issues.push("UNTRUSTED_PROFILE");
  for (const observation of [bundle.pre, bundle.post]) {
    if (sha256(observation.targetCode) !== trustedProfile?.routerCodeFingerprint || sha256(observation.inputCode) !== trustedProfile?.inputCodeFingerprint || sha256(observation.outputCode) !== trustedProfile?.outputCodeFingerprint) issues.push("UNTRUSTED_CODE_IDENTITY");
  }
  const decoded = (() => { try { return decodeV3ExactInputSingle(call.data); } catch (error) { issues.push(`CALLDATA:${error.message}`); return null; } })();
  if (normalized.calls.length !== 1 || normalized.chainId !== bundle.request.chainId || normalized.subject !== bundle.request.sender || call.to !== bundle.request.target || call.data !== bundle.request.data || call.value !== bundle.request.value) issues.push("EXECUTION_BINDING_MISMATCH");
  if (bundle.coverage.status !== "COMPLETE" || bundle.coverage.unsupported.length) issues.push("PARTIAL_COVERAGE");
  const balanceDeltas = [];
  const inputDelta = signedDelta(bundle.pre.inputBalance, bundle.post.inputBalance);
  const outputDelta = signedDelta(bundle.pre.outputBalance, bundle.post.outputBalance);
  const settlementCounterparty = trustedProfile?.profile === "ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1" ? trustedProfile.pool : bundle.request.target;
  if (inputDelta.rawAmount !== "0") balanceDeltas.push({ order: balanceDeltas.length, direction: inputDelta.direction, asset: bundle.request.inputToken, rawAmount: inputDelta.rawAmount, from: inputDelta.direction === "OUTFLOW" ? bundle.request.sender : settlementCounterparty, to: settlementCounterparty });
  if (outputDelta.rawAmount !== "0") balanceDeltas.push({ order: balanceDeltas.length, direction: outputDelta.direction, asset: bundle.request.outputToken, rawAmount: outputDelta.rawAmount, from: settlementCounterparty, to: bundle.request.recipient });
  const allowanceObservations = [{ order: 0, owner: bundle.request.sender, asset: bundle.request.inputToken, spender: bundle.request.allowanceSpender, beforeRawAmount: bundle.pre.allowance, afterRawAmount: bundle.post.allowance }];
  if (bundle.pre.targetCodeHash === null || bundle.post.targetCodeHash === null || bundle.pre.targetCodeHash !== bundle.post.targetCodeHash) issues.push("TARGET_CODE_UNAVAILABLE_OR_CHANGED");
  if (bundle.receipt.status !== "0x1") issues.push("EXECUTION_REVERTED");
  if (decoded !== null) {
    if (decoded.tokenIn !== bundle.request.inputToken || decoded.tokenOut !== bundle.request.outputToken) issues.push("TOKEN_PAIR_MISMATCH");
    if (decoded.recipient !== bundle.request.recipient) issues.push("RECIPIENT_MISMATCH");
    if (inputDelta.direction !== "OUTFLOW" || inputDelta.rawAmount !== decoded.amountIn) issues.push("INPUT_DELTA_MISMATCH");
    if (outputDelta.direction !== "INFLOW" || BigInt(outputDelta.rawAmount) < BigInt(decoded.amountOutMinimum)) issues.push("OUTPUT_DELTA_MISMATCH");
  }
  const evidence = {
    evidenceType: "xguard-reference-execution-evidence-v0.1",
    executionFingerprintRef: fingerprint(normalized),
    calls: [{ callId: call.callId, runtimeCodeHash: bundle.post.targetCodeHash ?? `0x${"00".repeat(32)}`, adapterId: "org.xguard.profile.swap-exact-in-v3", adapterVersion: "0.1.0", coverageStatus: issues.length === 0 ? "COMPLETE" : "UNKNOWN", balanceDeltas, allowanceObservations, permit2Observations: [], provenance: "LOCAL_ANVIL_EXECUTION" }]
  };
  return { evidence, rawObservation: bundle, rawObservationFingerprint: rawEvidenceFingerprint(bundle), issues, status: issues.length === 0 ? "COMPLETE" : "UNKNOWN" };
}

export function compareDifferential({ decoded, evidenceResult, authorizedRecipient, authorizedTarget, expectedAmountIn }) {
  const actual = evidenceResult.rawObservation;
  if (evidenceResult.status !== "COMPLETE") return { result: "INCOMPLETE", reasons: evidenceResult.issues };
  const reasons = [];
  if (actual.request.target !== authorizedTarget) reasons.push("TARGET_MISMATCH");
  if (actual.request.recipient !== authorizedRecipient) reasons.push("RECIPIENT_MISMATCH");
  if (decoded.amountIn !== expectedAmountIn) reasons.push("AMOUNT_MISMATCH");
  return { result: reasons.length === 0 ? "MATCH" : "MISMATCH", reasons, predicted: { inputToken: decoded.tokenIn, outputToken: decoded.tokenOut, amountIn: decoded.amountIn, recipient: decoded.recipient }, actual: { transactionHash: actual.transactionHash, receiptStatus: actual.receipt.status, inputBalanceBefore: actual.pre.inputBalance, inputBalanceAfter: actual.post.inputBalance, outputBalanceBefore: actual.pre.outputBalance, outputBalanceAfter: actual.post.outputBalance, targetCodeHash: actual.post.targetCodeHash } };
}

export function sha256(value) { return `sha256:${createHash("sha256").update(value).digest("hex")}`; }

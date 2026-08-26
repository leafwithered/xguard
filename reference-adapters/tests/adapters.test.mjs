import assert from "node:assert/strict";
import test from "node:test";
import { buildConsequences, evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { shouldExecute } from "../../reference-kernel/src/containment.mjs";
import {
  ADDRESSES, CODE_HASHES, approveCalldata, evidenceFor, evaluationContext, hiddenApprovalScenario, passExecution,
  permit2Calldata, registry, registryEntries, treasuryManifest, unsupportedNestedScenario, v2Calldata, v3Calldata
} from "../examples/fixtures.mjs";
import {
  ReferenceEvmConsequenceBuilder, ReferenceProfileRegistry, SELECTORS, authorizationRelevantProjection, callSelector,
  decodeBytesCall, decodeErc20Approve, decodeErc20Transfer, decodeErc20TransferFrom, decodePermit2Approve, decodeV2SwapExactIn,
  decodeV3ExactInputSingle, encodeStaticCall, encodeWord, normalizeExecution
} from "../src/index.mjs";

const builder = () => new ReferenceEvmConsequenceBuilder(registry());
const evaluate = (execution, evidence) => evaluateAuthorization({ manifest: treasuryManifest(), proposedExecution: execution, stateContext: evidence, evaluationContext: evaluationContext(), consequenceBuilder: builder() });
const maximum = ((1n << 256n) - 1n).toString(10);

test("strict standard ABI decoders produce canonical values", async (suite) => {
  await suite.test("ERC20 transfer", () => {
    const data = encodeStaticCall(SELECTORS.ERC20_TRANSFER, [ADDRESSES.treasury, "7"], ["address", "uint256"]);
    assert.deepEqual(decodeErc20Transfer(data), { method: "transfer", to: ADDRESSES.treasury, amount: "7" });
  });
  await suite.test("ERC20 transferFrom", () => {
    const data = encodeStaticCall(SELECTORS.ERC20_TRANSFER_FROM, [ADDRESSES.treasury, ADDRESSES.pool, "9"], ["address", "address", "uint256"]);
    assert.deepEqual(decodeErc20TransferFrom(data), { method: "transferFrom", from: ADDRESSES.treasury, to: ADDRESSES.pool, amount: "9" });
  });
  await suite.test("ERC20 approve", () => assert.deepEqual(decodeErc20Approve(approveCalldata("100")), { method: "approve", spender: ADDRESSES.spender, amount: "100" }));
  await suite.test("Permit2 approve selected shape", () => assert.deepEqual(decodePermit2Approve(permit2Calldata("12", "400")), { method: "permit2Approve", token: ADDRESSES.usdc, spender: ADDRESSES.spender, amount: "12", expiration: "400" }));
  await suite.test("V2 exact input", () => {
    const decoded = decodeV2SwapExactIn(v2Calldata());
    assert.equal(decoded.amountIn, "9500"); assert.equal(decoded.amountOutMinimum, "3"); assert.deepEqual(decoded.path, [ADDRESSES.usdc, ADDRESSES.weth]); assert.equal(decoded.recipient, ADDRESSES.treasury);
  });
  await suite.test("V3 exactInputSingle tuple", () => {
    const decoded = decodeV3ExactInputSingle(v3Calldata());
    assert.equal(decoded.amountIn, "9500"); assert.equal(decoded.amountOutMinimum, "3"); assert.equal(decoded.fee, "3000"); assert.equal(decoded.tokenOut, ADDRESSES.weth);
  });
  await suite.test("dynamic bytes", () => {
    const encoded = `0x12345678${encodeWord("32", "uint256")}${encodeWord("3", "uint256")}aabbcc${"0".repeat(58)}`;
    assert.equal(decodeBytesCall(encoded, "0x12345678", ["bytes"], 0), "0xaabbcc");
  });
});

test("ABI malformations are rejected deterministically", async (suite) => {
  const staticGood = approveCalldata("1");
  const v2Good = v2Calldata();
  const v3Good = v3Calldata();
  const replaceWord = (data, index, encoded) => `${data.slice(0, 10 + index * 64)}${encoded}${data.slice(10 + (index + 1) * 64)}`;
  const cases = [
    ["too short", () => decodeErc20Approve("0x09")],
    ["wrong selector", () => decodeErc20Approve(`${SELECTORS.ERC20_TRANSFER}${staticGood.slice(10)}`)],
    ["nonzero address padding", () => decodeErc20Approve(replaceWord(staticGood, 0, `01${staticGood.slice(12, 74)}`))],
    ["static trailing word", () => decodeErc20Approve(`${staticGood}${"0".repeat(64)}`)],
    ["static truncation", () => decodeErc20Approve(staticGood.slice(0, -2))],
    ["invalid dynamic offset", () => decodeV2SwapExactIn(replaceWord(v2Good, 2, encodeWord("192", "uint256")))],
    ["zero length V2 path", () => decodeV2SwapExactIn(replaceWord(v2Good, 5, encodeWord("0", "uint256")))],
    ["V2 path out of bounds", () => decodeV2SwapExactIn(replaceWord(v2Good, 5, encodeWord("9", "uint256")))],
    ["V2 trailing word", () => decodeV2SwapExactIn(`${v2Good}${"0".repeat(64)}`)],
    ["V3 extra tuple word", () => decodeV3ExactInputSingle(`${v3Good}${"0".repeat(64)}`)],
    ["V3 truncated tuple", () => decodeV3ExactInputSingle(v3Good.slice(0, -64))],
    ["V3 uint24 overflow", () => decodeV3ExactInputSingle(replaceWord(v3Good, 2, encodeWord(1n << 24n, "uint256")))],
    ["Permit2 uint160 overflow", () => decodePermit2Approve(encodeStaticCall(SELECTORS.PERMIT2_APPROVE, [ADDRESSES.usdc, ADDRESSES.spender, 1n << 160n, "1"], ["address", "address", "uint256", "uint48"]))],
    ["Permit2 uint48 overflow", () => decodePermit2Approve(encodeStaticCall(SELECTORS.PERMIT2_APPROVE, [ADDRESSES.usdc, ADDRESSES.spender, "1", 1n << 48n], ["address", "address", "uint160", "uint256"]))]
  ];
  for (const [name, operation] of cases) await suite.test(name, () => assert.throws(operation, /MALFORMED_ABI|UNSUPPORTED_SELECTOR/));
});

test("execution model rejects ambiguity before profile evaluation", async (suite) => {
  const cases = [
    ["noncanonical hex", (value) => { value.calls[0].data = value.calls[0].data.toUpperCase(); }],
    ["unsafe order", (value) => { value.calls[0].order = 1; }],
    ["duplicate call ID", (value) => { value.calls.push({ ...value.calls[0], order: 1 }); }],
    ["missing root", (value) => { value.rootCallId = "absent"; }],
    ["forward parent", (value) => { value.calls[0].parentCallId = "call-001"; }],
    ["unknown field", (value) => { value.hidden = true; }]
  ];
  for (const [name, mutate] of cases) await suite.test(name, () => { const value = passExecution(); mutate(value); assert.throws(() => normalizeExecution(value)); });
});

test("registry is chain/target/code/profile/version bound", () => {
  const entries = registryEntries();
  const resolved = new ReferenceProfileRegistry(entries).resolve(196, ADDRESSES.routerV2);
  assert.equal(resolved.runtimeCodeHash, CODE_HASHES.routerV2); assert.equal(resolved.profile, "SWAP_EXACT_IN_V01");
  assert.equal(new ReferenceProfileRegistry(entries).resolve(1, ADDRESSES.routerV2), null);
  assert.throws(() => new ReferenceProfileRegistry([{ ...entries[0], runtimeCodeHash: "0x00" }]));
});

test("complete V2 and V3 routes PASS with equal authorization projection", () => {
  const v2Execution = passExecution("V2"); const v3Execution = passExecution("V3");
  const v2 = evaluate(v2Execution, evidenceFor(v2Execution)); const v3 = evaluate(v3Execution, evidenceFor(v3Execution));
  assert.equal(v2.decision, "PASS"); assert.equal(v3.decision, "PASS"); assert.equal(v2.shouldExecute, true); assert.equal(v3.shouldExecute, true);
  assert.notEqual(fingerprint(v2.graph), fingerprint(v3.graph));
  assert.deepEqual(authorizationRelevantProjection(v2.graph), authorizationRelevantProjection(v3.graph));
});

test("ERC20 transfer and transferFrom graphs require exact subject-oriented movement evidence", async (suite) => {
  for (const [name, data, from, to, amount] of [
    ["transfer", encodeStaticCall(SELECTORS.ERC20_TRANSFER, [ADDRESSES.pool, "7"], ["address", "uint256"]), ADDRESSES.treasury, ADDRESSES.pool, "7"],
    ["transferFrom", encodeStaticCall(SELECTORS.ERC20_TRANSFER_FROM, [ADDRESSES.treasury, ADDRESSES.pool, "9"], ["address", "address", "uint256"]), ADDRESSES.treasury, ADDRESSES.pool, "9"]
  ]) await suite.test(name, () => {
    const call = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.dai, value: "0", data, callType: "CALL" };
    const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "ASSET_TRANSFER", rootCallId: call.callId, calls: [call] };
    const entry = registry().resolve(196, call.to);
    const evidence = { evidenceType: "xguard-reference-execution-evidence-v0.1", executionFingerprintRef: fingerprint(normalizeExecution(execution)), calls: [{ callId: call.callId, runtimeCodeHash: entry.runtimeCodeHash, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion, coverageStatus: "COMPLETE", balanceDeltas: [
      { order: 0, direction: "OUTFLOW", asset: ADDRESSES.dai, rawAmount: amount, from, to }
    ], allowanceObservations: [], permit2Observations: [], provenance: "REFERENCE_OFFLINE_EVIDENCE" }] };
    const graph = buildConsequences(execution, evidence, builder());
    assert.equal(graph.coverage.status, "COMPLETE"); assert.deepEqual(graph.nodes.map((node) => node.effectType), ["ASSET_OUTFLOW"]);
    evidence.calls[0].balanceDeltas[0].rawAmount = (BigInt(amount) - 1n).toString(10);
    const partial = buildConsequences(execution, evidence, builder()); assert.equal(partial.coverage.status, "PARTIAL"); assert.equal(partial.nodes.at(-1).reasonCode, "TRANSFER_EVIDENCE_INCONSISTENT");
  });
});

test("amountOutMinimum is not mistaken for actual inflow", () => {
  const execution = passExecution(); execution.calls[0].data = v2Calldata("9500", "1");
  const evidence = evidenceFor(execution, { inflow: "4" });
  const result = evaluate(execution, evidence);
  assert.equal(result.graph.nodes.find((node) => node.effectType === "ASSET_INFLOW").rawAmount, "4");
  assert.equal(result.decision, "PASS");
});

test("hidden MAX_UINT approve is a complete definitive VIOLATION", () => {
  const scenario = hiddenApprovalScenario(); const result = evaluate(scenario.execution, scenario.evidence);
  assert.equal(result.graph.coverage.status, "COMPLETE"); assert.equal(result.decision, "VIOLATION"); assert.equal(result.shouldExecute, false);
  const reasons = new Set(result.containment.findings.filter((item) => item.status === "VIOLATION").map((item) => item.reasonCode));
  for (const reason of ["ALLOWANCE_INCREASE_FORBIDDEN", "FINAL_ALLOWANCE_EXCEEDS_MAXIMUM", "ALLOWANCE_INCREASE_EXCEEDS_MAXIMUM", "POST_ALLOWANCE_NONZERO"]) assert.equal(reasons.has(reason), true);
});

test("approve semantics cover zero, bounded, maximum and revoke post-state", async (suite) => {
  for (const [name, before, after, expected] of [["zero", "0", "0", "PASS"], ["bounded increase", "0", "100", "VIOLATION"], ["maximum", "0", maximum, "VIOLATION"], ["revoke", "100", "0", "PASS"]]) {
    await suite.test(name, () => {
      const call = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.usdc, value: "0", data: approveCalldata(after), callType: "CALL" };
      const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "APPROVAL", rootCallId: call.callId, calls: [call] };
      const entry = registry().resolve(196, ADDRESSES.usdc);
      const evidence = { evidenceType: "xguard-reference-execution-evidence-v0.1", executionFingerprintRef: fingerprint(normalizeExecution(execution)), calls: [{ callId: call.callId, runtimeCodeHash: entry.runtimeCodeHash, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion, coverageStatus: "COMPLETE", balanceDeltas: [], allowanceObservations: [{ order: 0, owner: ADDRESSES.treasury, asset: ADDRESSES.usdc, spender: ADDRESSES.spender, beforeRawAmount: before, afterRawAmount: after }], permit2Observations: [], provenance: "REFERENCE_OFFLINE_EVIDENCE" }] };
      const graph = buildConsequences(execution, evidence, builder());
      assert.equal(graph.coverage.status, "COMPLETE"); assert.equal(graph.nodes[0].afterRawAmount, after);
      if (expected === "PASS") assert.equal(graph.nodes[0].delta.direction === "INCREASE", false);
    });
  }
});

test("extra DAI outflow is surfaced and violates the closed asset scope", () => {
  const execution = passExecution(); const result = evaluate(execution, evidenceFor(execution, { extraDai: true }));
  assert.equal(result.decision, "VIOLATION"); assert.equal(result.graph.coverage.status, "COMPLETE");
  assert.equal(result.containment.findings.some((item) => item.reasonCode === "UNAUTHORIZED_ASSET_OUTFLOW"), true);
});

test("unsupported nested calls compose as UNKNOWN_EFFECT and block", () => {
  const scenario = unsupportedNestedScenario(); const result = evaluate(scenario.execution, scenario.evidence);
  assert.equal(result.decision, "UNDETERMINED"); assert.equal(result.shouldExecute, false); assert.equal(result.graph.coverage.status, "PARTIAL");
  assert.equal(result.graph.nodes.some((node) => node.effectType === "UNKNOWN_EFFECT" && node.reasonCode === "UNREGISTERED_TARGET"), true);
});

test("transfer + swap composition retains the sibling outflow", () => {
  const transfer = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.dai, value: "0", data: encodeStaticCall(SELECTORS.ERC20_TRANSFER, [ADDRESSES.pool, "1"], ["address", "uint256"]), callType: "CALL" };
  const swap = structuredClone(passExecution().calls[0]); swap.callId = "call-001"; swap.order = 1;
  const execution = { ...passExecution(), rootCallId: "call-001", calls: [transfer, swap] };
  const evidence = evidenceFor(execution); const transferEvidence = evidence.calls.find((item) => item.callId === "call-000");
  transferEvidence.balanceDeltas.push({ order: 0, direction: "OUTFLOW", asset: ADDRESSES.dai, rawAmount: "1", from: ADDRESSES.treasury, to: ADDRESSES.pool });
  const result = evaluate(execution, evidence);
  assert.equal(result.graph.coverage.status, "COMPLETE"); assert.equal(result.decision, "VIOLATION");
  assert.equal(result.graph.nodes.some((node) => node.effectType === "ASSET_OUTFLOW" && node.asset.address === ADDRESSES.dai), true);
});

test("approval before or after the primary swap remains visible", () => {
  const before = hiddenApprovalScenario(); const beforeResult = evaluate(before.execution, before.evidence);
  const approve = structuredClone(before.execution.calls[0]); approve.callId = "call-001"; approve.order = 1;
  const swap = structuredClone(before.execution.calls[1]); swap.callId = "call-000"; swap.order = 0;
  const afterExecution = { ...passExecution(), rootCallId: "call-000", calls: [swap, approve] };
  const afterEvidence = evidenceFor(afterExecution, { outflow: "8000", allowanceBefore: maximum, allowanceAfter: maximum });
  afterEvidence.calls.find((item) => item.callId === "call-001").allowanceObservations[0].beforeRawAmount = "0";
  const afterResult = evaluate(afterExecution, afterEvidence);
  assert.equal(beforeResult.decision, "VIOLATION"); assert.equal(afterResult.decision, "VIOLATION");
  assert.equal(afterResult.graph.nodes.some((node) => node.effectType === "ALLOWANCE_CHANGE" && node.afterRawAmount === maximum), true);
});

test("Permit2 selected approve decodes but remains explicitly partial", () => {
  const call = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.permit2, value: "0", data: permit2Calldata("12", "400"), callType: "CALL" };
  const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "APPROVAL", rootCallId: call.callId, calls: [call] };
  const entry = registry().resolve(196, call.to);
  const evidence = { evidenceType: "xguard-reference-execution-evidence-v0.1", executionFingerprintRef: fingerprint(normalizeExecution(execution)), calls: [{ callId: call.callId, runtimeCodeHash: entry.runtimeCodeHash, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion, coverageStatus: "COMPLETE", balanceDeltas: [], allowanceObservations: [], permit2Observations: [{ order: 0, owner: ADDRESSES.treasury, token: ADDRESSES.usdc, spender: ADDRESSES.spender, amount: "12", expiration: "400", nonceBefore: "7", nonceAfter: "8" }], provenance: "REFERENCE_OFFLINE_EVIDENCE" }] };
  const graph = buildConsequences(execution, evidence, builder());
  assert.equal(graph.coverage.status, "UNKNOWN"); assert.equal(graph.nodes[0].reasonCode, "PERMIT2_STATE_DIMENSIONS_UNREPRESENTED");
});

test("fee-on-transfer / ABI-only target remains UNDETERMINED", () => {
  const call = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.feeToken, value: "0", data: encodeStaticCall(SELECTORS.ERC20_TRANSFER, [ADDRESSES.pool, "100"], ["address", "uint256"]), callType: "CALL" };
  const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "ASSET_TRANSFER", rootCallId: call.callId, calls: [call] };
  const entry = registry().resolve(196, call.to);
  const evidence = { evidenceType: "xguard-reference-execution-evidence-v0.1", executionFingerprintRef: fingerprint(normalizeExecution(execution)), calls: [{ callId: call.callId, runtimeCodeHash: entry.runtimeCodeHash, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion, coverageStatus: "PARTIAL", balanceDeltas: [], allowanceObservations: [], permit2Observations: [], provenance: "REFERENCE_OFFLINE_EVIDENCE" }] };
  const graph = buildConsequences(execution, evidence, builder()); assert.equal(graph.coverage.status, "UNKNOWN"); assert.equal(graph.nodes[0].reasonCode, "REFERENCE_BINDING_MISMATCH");
});

test("fingerprint, code hash, adapter version, coverage and balance mismatches fail closed", async (suite) => {
  const mutations = [
    ["execution fingerprint", (evidence) => { evidence.executionFingerprintRef = `sha256:${"0".repeat(64)}`; }, "EXECUTION_FINGERPRINT_MISMATCH"],
    ["runtime code hash", (evidence) => { evidence.calls[0].runtimeCodeHash = `0x${"ff".repeat(32)}`; }, "REFERENCE_BINDING_MISMATCH"],
    ["adapter version", (evidence) => { evidence.calls[0].adapterVersion = "9.9.9"; }, "REFERENCE_BINDING_MISMATCH"],
    ["coverage", (evidence) => { evidence.calls[0].coverageStatus = "PARTIAL"; }, "REFERENCE_BINDING_MISMATCH"],
    ["balance delta", (evidence) => { evidence.calls[0].balanceDeltas[0].rawAmount = "9499"; }, "SWAP_EVIDENCE_INCONSISTENT"],
    ["recipient", (evidence) => { evidence.calls[0].balanceDeltas[1].to = ADDRESSES.attacker; }, "BALANCE_DIRECTION_INCONSISTENT"]
  ];
  for (const [name, mutate, reason] of mutations) await suite.test(name, () => {
    const execution = passExecution(); const evidence = evidenceFor(execution); mutate(evidence);
    const graph = buildConsequences(execution, evidence, builder()); assert.notEqual(graph.coverage.status, "COMPLETE"); assert.equal(graph.nodes.some((node) => node.reasonCode === reason), true);
  });
});

test("call selector is deterministic and graph state binding is evidence fingerprinted", () => {
  const scenario = hiddenApprovalScenario(); const graph = buildConsequences(scenario.execution, scenario.evidence, builder());
  assert.equal(callSelector(scenario.execution.calls[0].data), SELECTORS.ERC20_APPROVE);
  assert.equal(graph.stateBindings.every((binding) => /^sha256:[0-9a-f]{64}$/u.test(binding.fingerprint)), true);
  assert.equal(graph.nodes.filter((node) => node.effectType === "ALLOWANCE_CHANGE").every((node) => node.evidence[0].source === "REFERENCE_OFFLINE_EVIDENCE"), true);
});

test("deterministic rebuild produces byte-identical canonical graph", () => {
  const execution = passExecution(); const evidence = evidenceFor(execution);
  const first = buildConsequences(execution, evidence, builder()); const second = buildConsequences(structuredClone(execution), structuredClone(evidence), builder());
  assert.deepEqual(first, second); assert.equal(fingerprint(first), fingerprint(second));
});

test("shouldExecute requires both PASS and complete coverage", () => {
  const execution = passExecution(); const pass = evaluate(execution, evidenceFor(execution)); assert.equal(shouldExecute(pass.containment), true);
  const unknown = unsupportedNestedScenario(); assert.equal(shouldExecute(evaluate(unknown.execution, unknown.evidence).containment), false);
});

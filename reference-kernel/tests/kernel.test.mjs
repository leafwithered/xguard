#!/usr/bin/env node

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { assertConsequenceBuilder, buildConsequences, canonicalJSONString, compileAuthorization, evaluateAuthorization, evaluateContainment, fingerprint, shouldExecute, SyntheticConsequenceBuilder } from "../src/index.mjs";
import { ADDRESSES, context, passExecution, syntheticStateContext, treasuryManifest, unknownExecution, violationExecution, violationStateContext } from "../examples/fixtures.mjs";

const builder = new SyntheticConsequenceBuilder();
const token = (address) => ({ assetType: "TOKEN", address });

function evaluate({ execution = passExecution(), manifest = treasuryManifest(), stateContext = syntheticStateContext(), evaluationContext = context(), consequenceBuilder = builder } = {}) {
  const outcome = evaluateAuthorization({ manifest, proposedExecution: execution, stateContext, evaluationContext, consequenceBuilder });
  return { ...outcome, result: outcome.containment };
}

function addAuthority(execution, stateContext, { kind = "UNSPECIFIED", asset = null, grantee = ADDRESSES.attacker } = {}) {
  execution.operations.push({ type: "AUTHORITY_CHANGE", authoritySubject: ADDRESSES.treasury, authorityKind: kind, asset, grantee, stateBinding: "authority-state" });
  stateContext.bindings.push({ bindingType: "SYNTHETIC_SNAPSHOT", reference: "authority-state", value: { before: false, after: true } });
}

test("public consequence-builder and composition APIs are runnable", () => {
  assert.equal(assertConsequenceBuilder(builder), builder);
  assert.equal(builder.supports(passExecution()), true);
  assert.deepEqual(compileAuthorization(treasuryManifest()), evaluate().ir);
  assert.deepEqual(buildConsequences(passExecution(), syntheticStateContext(), builder), evaluate().graph);
});

test("canonicalization is deterministic, locale-independent, and value-sensitive", () => {
  assert.equal(canonicalJSONString({ z: 1, a: { y: "2", x: "1" } }), canonicalJSONString({ a: { x: "1", y: "2" }, z: 1 }));
  assert.equal(fingerprint({ a: "1", b: "2" }), fingerprint({ b: "2", a: "1" }));
  assert.notEqual(fingerprint({ a: "1" }), fingerprint({ a: "2" }));
  assert.throws(() => canonicalJSONString({ amount: 1.5 }), /safe/);
  assert.throws(() => canonicalJSONString({ amount: Number.MAX_SAFE_INTEGER + 1 }), /safe/);
  assert.throws(() => canonicalJSONString({ bad: "\ud800" }), /unpaired/);
});

test("Manifest compilation normalizes set ordering and assigns stable invariant IDs", () => {
  const left = treasuryManifest();
  const right = treasuryManifest();
  right.constraints.reverse();
  right.allowanceChangePolicy.rules.reverse();
  const leftIr = compileAuthorization(left);
  const rightIr = compileAuthorization(right);
  assert.deepEqual(leftIr, rightIr);
  assert.deepEqual(leftIr.invariants.map((item) => item.id), leftIr.invariants.map((_, index) => `inv-${String(index).padStart(3, "0")}`));
  assert.deepEqual(leftIr.invariants.filter((item) => ["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"].includes(item.type)).map((item) => item.type), ["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"]);
  assert.equal(leftIr.invariants.every((item) => ["NONE", "PRE_STATE", "POST_STATE", "PRE_AND_POST_STATE"].includes(item.stateRequirement)), true);
});

test("published v0.4 schema examples match executable compiler output", () => {
  const manifestSchema = JSON.parse(readFileSync(new URL("../../schemas/authorization-manifest-v0.4.schema.json", import.meta.url), "utf8"));
  const irSchema = JSON.parse(readFileSync(new URL("../../schemas/invariant-ir-v0.4.schema.json", import.meta.url), "utf8"));
  assert.deepEqual(compileAuthorization(manifestSchema.examples[0]), irSchema.examples[0]);
});

test("compiler rejects unknown fields, unsafe chain IDs, and native allowance assets", () => {
  const unknown = treasuryManifest(); unknown.implicitPermission = "allow";
  assert.throws(() => compileAuthorization(unknown), /unsupported field/);
  const unsafe = treasuryManifest(); unsafe.chainScope.chainId = Number.MAX_SAFE_INTEGER + 1;
  assert.throws(() => compileAuthorization(unsafe), /chainScope/);
  const native = treasuryManifest(); native.allowanceChangePolicy.rules[0].asset = { assetType: "NATIVE", address: null };
  assert.throws(() => compileAuthorization(native), /token contract/);
});

test("unsupported Manifest, state-context, and builder versions fail closed", () => {
  const manifest = treasuryManifest(); manifest.manifestType = "xguard-authorization-manifest-v9.9";
  assert.throws(() => compileAuthorization(manifest), /unsupported manifestType/);
  const state = syntheticStateContext(); state.stateContextType = "xguard-synthetic-state-context-v9.9";
  assert.throws(() => buildConsequences(passExecution(), state, builder), /unsupported synthetic state context/);
  assert.throws(() => buildConsequences({ ...passExecution(), semanticProfile: "UNSUPPORTED_PROFILE_V99" }, syntheticStateContext(), builder), /does not support/);
});

test("asset outflow, inflow, and zero post-allowance compute PASS", () => {
  const { graph, result } = evaluate();
  assert.equal(result.semanticResult, "PASS");
  assert.equal(result.coverageStatus, "COMPLETE");
  assert.equal(shouldExecute(result), true);
  assert.deepEqual(graph.nodes.map((node) => node.effectType), ["ASSET_OUTFLOW", "ASSET_INFLOW", "ALLOWANCE_CHANGE"]);
  assert.equal(graph.nodes.every((node, index) => node.nodeId === `node-${String(index).padStart(3, "0")}` && node.order === index), true);
});

test("synthetic builder output and state-binding IDs are deterministic", () => {
  const state = syntheticStateContext();
  state.bindings.push({ bindingType: "SYNTHETIC_SNAPSHOT", reference: "unused", value: { z: "2", a: "1" } });
  const reversed = structuredClone(state); reversed.bindings.reverse();
  const first = buildConsequences(passExecution(), state, builder);
  const second = buildConsequences(passExecution(), reversed, builder);
  assert.deepEqual(first, second);
  assert.equal(fingerprint(first), fingerprint(second));
});

test("ambiguous duplicate state references are rejected", () => {
  const state = syntheticStateContext();
  state.bindings.push({ bindingType: "SYNTHETIC_SNAPSHOT", reference: "allowance-state", value: { beforeRawAmount: "0", afterRawAmount: "1" } });
  assert.throws(() => buildConsequences(passExecution(), state, builder), /duplicate reference/);
});

test("allowance decrease to zero satisfies all four allowance policies", () => {
  const state = syntheticStateContext(); state.bindings[0].value = { beforeRawAmount: "50", afterRawAmount: "0" };
  const { graph, result } = evaluate({ stateContext: state });
  assert.deepEqual(graph.nodes.find((node) => node.effectType === "ALLOWANCE_CHANGE").delta, { direction: "DECREASE", rawAmount: "50" });
  assert.equal(result.semanticResult, "PASS");
});

test("hidden MAX_UINT allowance violates all four configured rules", () => {
  const { result } = evaluate({ execution: violationExecution(), stateContext: violationStateContext() });
  assert.equal(result.semanticResult, "VIOLATION");
  assert.equal(shouldExecute(result), false);
  const reasons = new Set(result.findings.filter((item) => item.status === "VIOLATION").map((item) => item.reasonCode));
  for (const reason of ["ALLOWANCE_INCREASE_FORBIDDEN", "FINAL_ALLOWANCE_EXCEEDS_MAXIMUM", "ALLOWANCE_INCREASE_EXCEEDS_MAXIMUM", "POST_ALLOWANCE_NONZERO"]) assert.equal(reasons.has(reason), true);
});

test("outflow and inflow equality boundaries PASS; one-unit deviations violate", () => {
  const equality = passExecution(); equality.operations[0].rawAmount = "10000"; equality.operations[1].rawAmount = "3";
  assert.equal(evaluate({ execution: equality }).result.semanticResult, "PASS");
  const over = passExecution(); over.operations[0].rawAmount = "10001";
  assert.equal(evaluate({ execution: over }).result.semanticResult, "VIOLATION");
  const under = passExecution(); under.operations[1].rawAmount = "2";
  assert.equal(evaluate({ execution: under }).result.semanticResult, "VIOLATION");
});

test("recipient and asset mutations are deterministic violations", () => {
  const recipient = passExecution(); recipient.operations[1].to = ADDRESSES.attacker;
  assert.equal(evaluate({ execution: recipient }).result.findings.some((item) => item.reasonCode === "RECIPIENT_NOT_ALLOWED"), true);
  const asset = passExecution(); asset.operations[0].asset = token(ADDRESSES.dai);
  const result = evaluate({ execution: asset }).result;
  assert.equal(result.semanticResult, "VIOLATION");
  assert.equal(result.findings.some((item) => item.reasonCode === "UNAUTHORIZED_ASSET_OUTFLOW"), true);
});

test("generic authority grant is represented and forbidden", () => {
  const execution = passExecution(); const state = syntheticStateContext(); addAuthority(execution, state);
  const { graph, result } = evaluate({ execution, stateContext: state });
  assert.equal(graph.nodes.at(-1).effectType, "AUTHORITY_CHANGE");
  assert.equal(result.semanticResult, "VIOLATION");
  assert.equal(result.findings.some((item) => item.reasonCode === "AUTHORITY_CHANGE_FORBIDDEN"), true);
});

test("unsupported authority semantics become UNKNOWN_EFFECT", () => {
  const execution = passExecution(); const state = syntheticStateContext();
  addAuthority(execution, state, { kind: "PROXY_ADMIN" });
  const { graph, result } = evaluate({ execution, stateContext: state });
  assert.equal(graph.nodes.at(-1).effectType, "UNKNOWN_EFFECT");
  assert.equal(graph.nodes.at(-1).reasonCode, "UNSUPPORTED_AUTHORITY_SEMANTICS");
  assert.equal(result.semanticResult, "UNDETERMINED");
});

test("token operator grant uses token-qualified closed operator policy", () => {
  const manifest = treasuryManifest({ operatorPolicy: { mode: "CLOSED_SET", operators: [{ owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), operator: ADDRESSES.spender }] } });
  const execution = passExecution(); const state = syntheticStateContext();
  addAuthority(execution, state, { kind: "TOKEN_OPERATOR", asset: token(ADDRESSES.usdc), grantee: ADDRESSES.spender });
  assert.equal(evaluate({ execution, manifest, stateContext: state }).result.semanticResult, "PASS");
  execution.operations.at(-1).asset = token(ADDRESSES.dai);
  assert.equal(evaluate({ execution, manifest, stateContext: state }).result.semanticResult, "VIOLATION");
});

test("unknown effects and partial coverage propagate UNDETERMINED", () => {
  const unknown = evaluate({ execution: unknownExecution() });
  assert.equal(unknown.graph.coverage.status, "PARTIAL");
  assert.equal(unknown.result.semanticResult, "UNDETERMINED");
  assert.equal(shouldExecute(unknown.result), false);
  assert.equal(unknown.result.findings.some((item) => item.reasonCode === "UNKNOWN_EFFECT_DENIED"), true);
  assert.equal(unknown.result.findings.every((item) => item.coverageRequirement === "COMPLETE" && "relevantEffectNodeIds" in item && "observedValues" in item && "authorizedBounds" in item), true);
});

test("REQUIRE_REVIEW unknown policy remains UNDETERMINED", () => {
  const result = evaluate({ execution: unknownExecution(), manifest: treasuryManifest({ unknownEffectPolicy: "REQUIRE_REVIEW" }) }).result;
  assert.equal(result.semanticResult, "UNDETERMINED");
  assert.equal(result.findings.some((item) => item.reasonCode === "UNKNOWN_EFFECT_REQUIRES_REVIEW"), true);
});

test("ambiguous adapter coverage prevents PASS", () => {
  const execution = passExecution(); execution.coverageComplete = false;
  const { graph, result } = evaluate({ execution });
  assert.equal(graph.coverage.status, "PARTIAL");
  assert.equal(result.semanticResult, "UNDETERMINED");
  assert.equal(result.findings.some((item) => item.reasonCode === "SEMANTIC_COVERAGE_INCOMPLETE"), true);
});

test("node-level non-complete coverage independently prevents PASS", () => {
  const ir = compileAuthorization(treasuryManifest());
  const graph = buildConsequences(passExecution(), syntheticStateContext(), builder);
  graph.nodes[0].coverageStatus = "PARTIAL";
  const result = evaluateContainment(ir, graph, context());
  assert.equal(result.semanticResult, "UNDETERMINED");
  assert.equal(shouldExecute(result), false);
});

test("a graph containing only unresolved semantics has UNKNOWN coverage", () => {
  const execution = unknownExecution();
  execution.operations = [execution.operations.at(-1)];
  const { graph, result } = evaluate({ execution });
  assert.equal(graph.coverage.status, "UNKNOWN");
  assert.equal(result.semanticResult, "UNDETERMINED");
});

test("missing allowance state becomes UNKNOWN_EFFECT and blocks", () => {
  const execution = passExecution(); delete execution.operations.at(-1).stateBinding;
  const { graph, result } = evaluate({ execution });
  assert.equal(graph.nodes.at(-1).effectType, "UNKNOWN_EFFECT");
  assert.equal(graph.nodes.at(-1).reasonCode, "MISSING_REQUIRED_STATE");
  assert.equal(graph.coverage.status, "PARTIAL");
  assert.equal(result.semanticResult, "UNDETERMINED");
});

test("an unresolved state-binding reference becomes UNKNOWN_EFFECT instead of throwing", () => {
  const execution = passExecution(); execution.operations.at(-1).stateBinding = "absent-state";
  const { graph, result } = evaluate({ execution });
  assert.equal(graph.nodes.at(-1).reasonCode, "MISSING_REQUIRED_STATE");
  assert.equal(result.semanticResult, "UNDETERMINED");
});

test("missing post-state cannot satisfy REQUIRE_ZERO_POST_ALLOWANCE", () => {
  const execution = passExecution(); execution.operations = execution.operations.filter((operation) => operation.type !== "ALLOWANCE_CHANGE");
  const { result } = evaluate({ execution });
  assert.equal(result.semanticResult, "UNDETERMINED");
  assert.equal(result.findings.some((item) => item.reasonCode === "POST_ALLOWANCE_NOT_OBSERVED"), true);
  assert.equal(result.findings.filter((item) => ["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"].includes(item.invariantType)).every((item) => item.status === "UNDETERMINED"), true);
});

test("definitive violation dominates simultaneous partial coverage", () => {
  const execution = unknownExecution(); execution.operations[0].rawAmount = "10001";
  const { result } = evaluate({ execution });
  assert.equal(result.semanticResult, "VIOLATION");
  assert.equal(result.coverageStatus, "PARTIAL");
});

test("unsafe protocol integers never enter a consequence graph", () => {
  const execution = passExecution(); execution.operations[0].rawAmount = Number.MAX_SAFE_INTEGER + 1;
  assert.throws(() => buildConsequences(execution, syntheticStateContext(), builder), /safe|canonical unsigned decimal string/);
});

test("lightweight mutations of a PASS baseline cannot preserve PASS", async (suite) => {
  const mutations = [
    ["outflow", ({ execution }) => { execution.operations[0].rawAmount = "10001"; }, "VIOLATION"],
    ["inflow", ({ execution }) => { execution.operations[1].rawAmount = "2"; }, "VIOLATION"],
    ["recipient", ({ execution }) => { execution.operations[1].to = ADDRESSES.attacker; }, "VIOLATION"],
    ["allowance after", ({ state }) => { state.bindings[0].value.afterRawAmount = "101"; }, "VIOLATION"],
    ["coverage", ({ execution }) => { execution.coverageComplete = false; }, "UNDETERMINED"],
    ["effect type", ({ execution }) => { execution.operations.push({ type: "FUTURE_EFFECT", target: ADDRESSES.novel }); }, "UNDETERMINED"],
    ["asset", ({ execution }) => { execution.operations[0].asset = token(ADDRESSES.dai); }, "VIOLATION"],
    ["unknown", ({ execution }) => { execution.operations.push({ type: "UNKNOWN_EFFECT", target: ADDRESSES.novel, callIdentity: "0xdeadbeef", reasonCode: "MUTATED_UNKNOWN", unresolvedEvidence: "mutation introduced unknown consequence" }); }, "UNDETERMINED"]
  ];
  for (const [name, mutate, expected] of mutations) await suite.test(name, () => {
    const input = { execution: passExecution(), state: syntheticStateContext() };
    mutate(input);
    const result = evaluate({ execution: input.execution, stateContext: input.state }).result;
    assert.equal(result.semanticResult, expected);
    assert.equal(shouldExecute(result), false);
  });
});

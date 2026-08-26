#!/usr/bin/env node
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import {
  ReferenceEvmConsequenceBuilder, SELECTORS, authorizationRelevantProjection, callSelector, decodeErc20Approve,
  decodePermit2Approve, decodeV2SwapExactIn, decodeV3ExactInputSingle
} from "../src/index.mjs";
import { evidenceFor, evaluationContext, hiddenApprovalScenario, passExecution, registry, treasuryManifest, unsupportedNestedScenario } from "./fixtures.mjs";

const builder = new ReferenceEvmConsequenceBuilder(registry());
const run = (execution, evidence) => evaluateAuthorization({ manifest: treasuryManifest(), proposedExecution: execution, stateContext: evidence, evaluationContext: evaluationContext(), consequenceBuilder: builder });
const decode = (call) => {
  const selector = callSelector(call.data);
  const decoded = selector === SELECTORS.ERC20_APPROVE ? decodeErc20Approve(call.data)
    : selector === SELECTORS.PERMIT2_APPROVE ? decodePermit2Approve(call.data)
      : selector === SELECTORS.V2_SWAP_EXACT_TOKENS_FOR_TOKENS ? decodeV2SwapExactIn(call.data)
        : selector === SELECTORS.V3_EXACT_INPUT_SINGLE ? decodeV3ExactInputSingle(call.data) : null;
  return { callId: call.callId, target: call.to, selector, profile: builder.registry.resolve(196, call.to)?.profile ?? "UNSUPPORTED", decoded: decoded ?? "UNSUPPORTED" };
};

const cases = [];
const add = (id, description, execution, evidence) => cases.push({ id, description, execution, evidence, outcome: run(execution, evidence) });
const case1 = passExecution("V2"); add("1", "complete 9500 USDC exact-input swap with observed output 4 >= authorized minimum 3 and zero allowance", case1, evidenceFor(case1));
const hidden = hiddenApprovalScenario(); add("2", "hidden MAX_UINT approval plus 8000 USDC swap", hidden.execution, hidden.evidence);
const case3 = passExecution("V2"); add("3", "extra DAI outflow", case3, evidenceFor(case3, { extraDai: true }));
const routeA = passExecution("V2"); add("4A", "V2 exact-input route", routeA, evidenceFor(routeA));
const routeB = passExecution("V3"); add("4B", "V3 exact-input-single route", routeB, evidenceFor(routeB));
const unsupported = unsupportedNestedScenario(); add("5", "unsupported nested selector/target", unsupported.execution, unsupported.evidence);

for (const item of cases) {
  const projection = authorizationRelevantProjection(item.outcome.graph);
  console.log(JSON.stringify({
    Case: item.id, Description: item.description, Profile: item.outcome.graph.semanticProfile,
    DecodedExecution: item.execution.calls.map(decode),
    EvidenceCoverage: { graph: item.outcome.graph.coverage, calls: item.evidence.calls.map((call) => ({ callId: call.callId, coverageStatus: call.coverageStatus, provenance: call.provenance })) },
    CanonicalSemanticConsequences: projection.consequences,
    ContainmentDecision: item.outcome.decision,
    Findings: item.outcome.containment.findings.filter((finding) => finding.status !== "PASS").map((finding) => ({ status: finding.status, invariantType: finding.invariantType, reasonCode: finding.reasonCode, relevantEffectNodeIds: finding.relevantEffectNodeIds })),
    Disposition: item.outcome.shouldExecute ? "WOULD_EXECUTE" : "BLOCK"
  }));
}
const routeAOutcome = cases.find((item) => item.id === "4A").outcome;
const routeBOutcome = cases.find((item) => item.id === "4B").outcome;
console.log(`ROUTE_PROJECTION_EQUIVALENT=${JSON.stringify(authorizationRelevantProjection(routeAOutcome.graph)) === JSON.stringify(authorizationRelevantProjection(routeBOutcome.graph))}`);
console.log(JSON.stringify({ Case: "6", Status: "PENDING_P0_3", Description: "No proof or attestation is fabricated by this reference demo" }));
const expected = ["PASS", "VIOLATION", "VIOLATION", "PASS", "PASS", "UNDETERMINED"];
const actual = cases.map((item) => item.outcome.decision);
console.log(`TREASURY_DEMO=${JSON.stringify(actual) === JSON.stringify(expected) ? "PASS" : "FAIL"} (${actual.join(",")})`);

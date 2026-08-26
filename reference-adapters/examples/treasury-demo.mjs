#!/usr/bin/env node
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder, authorizationRelevantProjection } from "../src/index.mjs";
import { evidenceFor, evaluationContext, hiddenApprovalScenario, passExecution, registry, treasuryManifest, unsupportedNestedScenario } from "./fixtures.mjs";

const builder = new ReferenceEvmConsequenceBuilder(registry());
const run = (execution, evidence) => evaluateAuthorization({ manifest: treasuryManifest(), proposedExecution: execution, stateContext: evidence, evaluationContext: evaluationContext(), consequenceBuilder: builder });
const lines = [];

const pass = run(passExecution("V2"), evidenceFor(passExecution("V2")));
lines.push(["1", "complete 9500 USDC exact-input swap with >=3 WETH and zero allowance", pass]);
const hidden = hiddenApprovalScenario();
lines.push(["2", "hidden MAX_UINT approval plus 8000 USDC swap", run(hidden.execution, hidden.evidence)]);
const extraExecution = passExecution("V2");
lines.push(["3", "extra DAI outflow", run(extraExecution, evidenceFor(extraExecution, { extraDai: true }))]);
const routeA = run(passExecution("V2"), evidenceFor(passExecution("V2")));
const routeB = run(passExecution("V3"), evidenceFor(passExecution("V3")));
lines.push(["4A", "V2 exact-input route", routeA]);
lines.push(["4B", "V3 exact-input-single route", routeB]);
const unsupported = unsupportedNestedScenario();
lines.push(["5", "unsupported nested selector/target", run(unsupported.execution, unsupported.evidence)]);

for (const [id, description, outcome] of lines) {
  console.log(`CASE ${id} | ${outcome.decision} | ${outcome.shouldExecute ? "WOULD_EXECUTE" : "BLOCK"} | ${outcome.graph.coverage.status} | ${description}`);
}
console.log(`ROUTE_PROJECTION_EQUIVALENT=${JSON.stringify(authorizationRelevantProjection(routeA.graph)) === JSON.stringify(authorizationRelevantProjection(routeB.graph))}`);
console.log("CASE 6 | PENDING_P0_3 | no proof or attestation is fabricated by this reference demo");
const expected = ["PASS", "VIOLATION", "VIOLATION", "PASS", "PASS", "UNDETERMINED"];
const actual = lines.map((line) => line[2].decision);
console.log(`TREASURY_DEMO=${JSON.stringify(actual) === JSON.stringify(expected) ? "PASS" : "FAIL"} (${actual.join(",")})`);

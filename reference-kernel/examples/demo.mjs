#!/usr/bin/env node

import { canonicalJSONString, evaluateAuthorization } from "../src/index.mjs";
import { context, passExecution, syntheticStateContext, treasuryManifest, unknownExecution, violationExecution, violationStateContext } from "./fixtures.mjs";

const cases = [
  ["PASS", passExecution(), syntheticStateContext()],
  ["VIOLATION", violationExecution(), violationStateContext()],
  ["UNDETERMINED", unknownExecution(), syntheticStateContext()]
];

for (const [name, proposedExecution, stateContext] of cases) {
  const outcome = evaluateAuthorization({ manifest: treasuryManifest(), proposedExecution, stateContext, evaluationContext: context() });
  console.log(JSON.stringify({
    Case: name,
    Decision: outcome.decision,
    Gate: outcome.shouldExecute ? "WOULD_EXECUTE" : "BLOCK",
    Coverage: outcome.graph.coverage,
    Findings: outcome.containment.findings,
    CanonicalGraph: canonicalJSONString(outcome.graph)
  }));
}

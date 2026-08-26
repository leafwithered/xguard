import { assertConsequenceBuilder } from "./builder-interface.mjs";
import { compileManifest } from "./compiler.mjs";
import { evaluateContainment, shouldExecute } from "./containment.mjs";
import { SyntheticConsequenceBuilder } from "./synthetic-builder.mjs";

export function compileAuthorization(manifest) {
  return compileManifest(manifest);
}

export function buildConsequences(proposedExecution, stateContext, consequenceBuilder = new SyntheticConsequenceBuilder()) {
  const builder = assertConsequenceBuilder(consequenceBuilder);
  if (!builder.supports(proposedExecution)) throw new TypeError("consequence builder does not support the proposed execution/profile");
  return builder.build(proposedExecution, stateContext);
}

export function evaluateAuthorization({ manifest, proposedExecution, stateContext, evaluationContext, consequenceBuilder } = {}) {
  const ir = compileAuthorization(manifest);
  const graph = buildConsequences(proposedExecution, stateContext, consequenceBuilder);
  const containment = evaluateContainment(ir, graph, evaluationContext);
  return {
    ir,
    graph,
    containment,
    decision: containment.semanticResult,
    shouldExecute: shouldExecute(containment)
  };
}

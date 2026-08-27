import { ADDRESSES, evidenceFor, evaluationContext, hiddenApprovalScenario, passExecution, registryEntries, treasuryManifest, unsupportedNestedScenario } from "../../reference-adapters/examples/fixtures.mjs";

export function semanticRegistry() { return { registryType: "xguard-semantic-profile-registry-v0.1", registryVersion: "0.1.0", entries: registryEntries() }; }
export function proofInputs(route = "V2", sequenceIdentifier = `treasury-${route.toLowerCase()}-001`) {
  const proposedExecution = passExecution(route);
  return { manifest: treasuryManifest(), proposedExecution, executionEvidence: evidenceFor(proposedExecution), semanticRegistry: semanticRegistry(), evaluationContext: evaluationContext(), sequenceIdentifier };
}
export function violationInputs() { const scenario = hiddenApprovalScenario(); return { manifest: treasuryManifest(), proposedExecution: scenario.execution, executionEvidence: scenario.evidence, semanticRegistry: semanticRegistry(), evaluationContext: evaluationContext(), sequenceIdentifier: "treasury-hidden-approval-001" }; }
export function extraOutflowInputs() { const proposedExecution = passExecution(); return { manifest: treasuryManifest(), proposedExecution, executionEvidence: evidenceFor(proposedExecution, { extraDai: true }), semanticRegistry: semanticRegistry(), evaluationContext: evaluationContext(), sequenceIdentifier: "treasury-extra-outflow-001" }; }
export function unknownInputs() { const scenario = unsupportedNestedScenario(); return { manifest: treasuryManifest(), proposedExecution: scenario.execution, executionEvidence: scenario.evidence, semanticRegistry: semanticRegistry(), evaluationContext: evaluationContext(), sequenceIdentifier: "treasury-unknown-001" }; }
export { ADDRESSES };

import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder } from "../../reference-adapters/src/builder.mjs";
import { normalizeExecution } from "../../reference-adapters/src/model.mjs";
import { componentFingerprints, proofBodyFingerprint, receiptBodyFingerprint, CANONICALIZATION_VERSION, HASH_SUITE } from "./fingerprints.mjs";
import { normalizeRegistrySnapshot, semanticBindings } from "./model.mjs";

function evaluateSources({ manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext }) {
  const registry = normalizeRegistrySnapshot(semanticRegistry);
  const execution = normalizeExecution(proposedExecution);
  const builder = new ReferenceEvmConsequenceBuilder(registry.entries);
  const result = evaluateAuthorization({ manifest, proposedExecution: execution, stateContext: executionEvidence, evaluationContext, consequenceBuilder: builder });
  return { registry, execution, result };
}

function executionBinding({ execution, manifest, evaluationContext, fingerprints, sequenceIdentifier }) {
  if (typeof sequenceIdentifier !== "string" || !/^[A-Za-z0-9._:-]{1,96}$/u.test(sequenceIdentifier)) throw new TypeError("sequenceIdentifier is required");
  return {
    bindingType: "xguard-execution-binding-v0.1", chainId: execution.chainId, authorizingAccount: execution.subject,
    executionFingerprint: fingerprints.proposedExecution, sequenceIdentifier,
    evaluatedAtUnixSeconds: evaluationContext.evaluatedAtUnixSeconds, validAfter: manifest.validity.validAfter, validUntil: manifest.validity.validUntil,
    registryFingerprint: fingerprints.semanticRegistry, stateEvidenceFingerprint: fingerprints.executionEvidence,
    observationBlock: { status: "ABSENT", provenance: "REFERENCE_OFFLINE_EVIDENCE" }
  };
}

export function generateAuthorizationProof({ manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext, sequenceIdentifier } = {}) {
  const { registry, execution, result } = evaluateSources({ manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext });
  if (result.containment.semanticResult !== "PASS" || result.graph.coverage.status !== "COMPLETE" || result.shouldExecute !== true) {
    throw new TypeError(`NOT_ELIGIBLE: containment=${result.containment.semanticResult}, coverage=${result.graph.coverage.status}`);
  }
  const sources = { manifest, proposedExecution: execution, executionEvidence, semanticRegistry: registry, evaluationContext };
  const derived = { invariantIR: result.ir, consequenceGraph: result.graph, containmentResult: result.containment };
  const fingerprints = componentFingerprints({ manifest, ir: result.ir, execution, evidence: executionEvidence, registry, graph: result.graph, containment: result.containment, evaluationContext });
  const body = {
    proofType: "xguard-authorization-proof-v0.3", authorizationId: result.ir.authorizationId,
    canonicalizationVersion: CANONICALIZATION_VERSION, hashSuite: HASH_SUITE,
    issuedAtUnixSeconds: evaluationContext.evaluatedAtUnixSeconds, completeCoverage: true,
    sourceInputs: sources, derivedArtifacts: derived, componentFingerprints: fingerprints,
    semanticBindings: semanticBindings(execution, registry), executionBinding: executionBinding({ execution, manifest, evaluationContext, fingerprints, sequenceIdentifier })
  };
  return { proofBody: body, proofFingerprint: proofBodyFingerprint(body) };
}

export function generateEvaluationReceipt({ manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext } = {}) {
  const { registry, execution, result } = evaluateSources({ manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext });
  const fingerprints = componentFingerprints({ manifest, ir: result.ir, execution, evidence: executionEvidence, registry, graph: result.graph, containment: result.containment, evaluationContext });
  const body = { receiptType: "xguard-evaluation-receipt-v0.1", authorizationId: result.ir.authorizationId, decision: result.containment.semanticResult, coverage: result.graph.coverage, findings: result.containment.findings, evaluatedAtUnixSeconds: evaluationContext.evaluatedAtUnixSeconds, sourceFingerprints: { manifest: fingerprints.manifest, proposedExecution: fingerprints.proposedExecution, executionEvidence: fingerprints.executionEvidence, semanticRegistry: fingerprints.semanticRegistry, evaluationContext: fingerprints.evaluationContext } };
  return { receiptBody: body, receiptFingerprint: receiptBodyFingerprint(body) };
}

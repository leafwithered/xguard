import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";

export const CANONICALIZATION_VERSION = "XGUARD_CANONICAL_JSON_V01";
export const HASH_SUITE = "SHA-256";

export const DOMAINS = Object.freeze({
  manifest: "XGUARD_MANIFEST_V04", ir: "XGUARD_IR_V04", execution: "XGUARD_EXECUTION_V01",
  evidence: "XGUARD_EXECUTION_EVIDENCE_V01", registry: "XGUARD_REGISTRY_V01", graph: "XGUARD_GRAPH_V01",
  containment: "XGUARD_CONTAINMENT_V04", context: "XGUARD_EVALUATION_CONTEXT_V01", proof: "XGUARD_PROOF_V03",
  receipt: "XGUARD_EVALUATION_RECEIPT_V01"
});

export function domainFingerprint(domain, version, payload) {
  return fingerprint({ domain, version, payload });
}

export function componentFingerprints({ manifest, ir, execution, evidence, registry, graph, containment, evaluationContext }) {
  return {
    manifest: domainFingerprint(DOMAINS.manifest, "0.4", manifest),
    invariantIR: domainFingerprint(DOMAINS.ir, "0.4", ir),
    proposedExecution: domainFingerprint(DOMAINS.execution, "0.1", execution),
    executionEvidence: domainFingerprint(DOMAINS.evidence, "0.1", evidence),
    semanticRegistry: domainFingerprint(DOMAINS.registry, "0.1", registry),
    consequenceGraph: domainFingerprint(DOMAINS.graph, "0.1", graph),
    containmentResult: domainFingerprint(DOMAINS.containment, "0.4", containment),
    evaluationContext: domainFingerprint(DOMAINS.context, "0.1", evaluationContext)
  };
}

export function proofBodyFingerprint(body) { return domainFingerprint(DOMAINS.proof, "0.3", body); }
export function receiptBodyFingerprint(body) { return domainFingerprint(DOMAINS.receipt, "0.1", body); }

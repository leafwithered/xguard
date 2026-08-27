import { compileAuthorization, buildConsequences } from "../../reference-kernel/src/api.mjs";
import { evaluateContainment, shouldExecute } from "../../reference-kernel/src/containment.mjs";
import { ReferenceEvmConsequenceBuilder } from "../../reference-adapters/src/builder.mjs";
import { normalizeEvidence, normalizeExecution } from "../../reference-adapters/src/model.mjs";
import { componentFingerprints, proofBodyFingerprint, CANONICALIZATION_VERSION, HASH_SUITE } from "../../reference-proof/src/fingerprints.mjs";
import { equalCanonical, normalizeRegistrySnapshot, semanticBindings, validateProofEnvelope } from "../../reference-proof/src/model.mjs";
import { verifyAuthorizationAttestation, verifyEvidenceAttestation } from "../../reference-trust/src/verifier.mjs";

function result(status, reasonCode, reconstructedContainment = null) { return { verificationType: "xguard-proof-verification-result-v0.1", status, reasonCode, reconstructedContainment }; }

function unsupportedBoundary(proof) {
  const body = proof?.proofBody;
  if (!body || typeof body !== "object") return null;
  if (body.proofType !== "xguard-authorization-proof-v0.3") return "UNSUPPORTED_PROOF_VERSION";
  if (body.canonicalizationVersion !== CANONICALIZATION_VERSION) return "UNSUPPORTED_CANONICALIZATION_VERSION";
  if (body.hashSuite !== HASH_SUITE) return "UNSUPPORTED_HASH_SUITE";
  if (body.sourceInputs?.manifest?.manifestType !== "xguard-authorization-manifest-v0.4") return "UNSUPPORTED_MANIFEST_VERSION";
  if (body.sourceInputs?.proposedExecution?.executionType !== "xguard-evm-execution-v0.1") return "UNSUPPORTED_EXECUTION_VERSION";
  if (body.sourceInputs?.executionEvidence?.evidenceType !== "xguard-reference-execution-evidence-v0.1") return "UNSUPPORTED_EVIDENCE_VERSION";
  if (body.sourceInputs?.semanticRegistry?.registryType !== "xguard-semantic-profile-registry-v0.1" || body.sourceInputs?.semanticRegistry?.registryVersion !== "0.1.0") return "UNSUPPORTED_REGISTRY_VERSION";
  if (body.derivedArtifacts?.invariantIR?.irType !== "xguard-invariant-ir-v0.4") return "UNSUPPORTED_IR_VERSION";
  if (body.derivedArtifacts?.consequenceGraph?.graphType !== "xguard-consequence-graph-v0.1") return "UNSUPPORTED_GRAPH_VERSION";
  if (body.derivedArtifacts?.containmentResult?.resultType !== "xguard-containment-result-v0.4") return "UNSUPPORTED_CONTAINMENT_VERSION";
  if (Array.isArray(body.semanticBindings?.adapters) && body.semanticBindings.adapters.some((entry) => entry?.adapterVersion !== "0.1.0")) return "UNSUPPORTED_ADAPTER_VERSION";
  return null;
}

export function verifyAuthorizationProof(serializedProof, { verificationTimeUnixSeconds } = {}) {
  const unsupported = unsupportedBoundary(serializedProof);
  if (unsupported) return result("UNSUPPORTED", unsupported);
  try {
    const proof = validateProofEnvelope(serializedProof);
    const body = proof.proofBody;
    const verificationTime = BigInt(verificationTimeUnixSeconds);
    const binding = body.executionBinding;
    if (verificationTime < BigInt(binding.validAfter)) return result("INVALID", "AUTHORIZATION_NOT_YET_VALID");
    if (verificationTime > BigInt(binding.validUntil)) return result("INVALID", "AUTHORIZATION_EXPIRED");
    if (verificationTime < BigInt(body.issuedAtUnixSeconds)) return result("INVALID", "PROOF_NOT_YET_ISSUED");

    const { manifest, proposedExecution, executionEvidence, semanticRegistry, evaluationContext } = body.sourceInputs;
    const execution = normalizeExecution(proposedExecution);
    normalizeEvidence(executionEvidence, execution);
    const registry = normalizeRegistrySnapshot(semanticRegistry);
    const ir = compileAuthorization(manifest);
    const graph = buildConsequences(execution, executionEvidence, new ReferenceEvmConsequenceBuilder(registry.entries));
    const containment = evaluateContainment(ir, graph, evaluationContext);
    const fingerprints = componentFingerprints({ manifest, ir, execution, evidence: executionEvidence, registry, graph, containment, evaluationContext });
    const rebuiltBindings = semanticBindings(execution, registry);
    const rebuiltExecutionBinding = {
      bindingType: "xguard-execution-binding-v0.1", chainId: execution.chainId, authorizingAccount: execution.subject,
      executionFingerprint: fingerprints.proposedExecution, sequenceIdentifier: binding.sequenceIdentifier,
      evaluatedAtUnixSeconds: evaluationContext.evaluatedAtUnixSeconds, validAfter: manifest.validity.validAfter, validUntil: manifest.validity.validUntil,
      registryFingerprint: fingerprints.semanticRegistry, stateEvidenceFingerprint: fingerprints.executionEvidence,
      observationBlock: { status: "ABSENT", provenance: "REFERENCE_OFFLINE_EVIDENCE" }
    };
    if (body.authorizationId !== ir.authorizationId) return result("INVALID", "AUTHORIZATION_ID_MISMATCH", containment);
    if (body.issuedAtUnixSeconds !== evaluationContext.evaluatedAtUnixSeconds) return result("INVALID", "ISSUED_AT_MISMATCH", containment);
    if (!equalCanonical(body.derivedArtifacts.invariantIR, ir)) return result("INVALID", "SUPPLIED_IR_MISMATCH", containment);
    if (!equalCanonical(body.derivedArtifacts.consequenceGraph, graph)) return result("INVALID", "SUPPLIED_GRAPH_MISMATCH", containment);
    if (!equalCanonical(body.derivedArtifacts.containmentResult, containment)) return result("INVALID", "SUPPLIED_CONTAINMENT_MISMATCH", containment);
    if (!equalCanonical(body.componentFingerprints, fingerprints)) return result("INVALID", "COMPONENT_FINGERPRINT_MISMATCH", containment);
    if (!equalCanonical(body.semanticBindings, rebuiltBindings)) return result("INVALID", "SEMANTIC_BINDING_MISMATCH", containment);
    if (!equalCanonical(binding, rebuiltExecutionBinding)) return result("INVALID", "EXECUTION_BINDING_MISMATCH", containment);
    if (proof.proofFingerprint !== proofBodyFingerprint(body)) return result("INVALID", "PROOF_FINGERPRINT_MISMATCH", containment);
    if (containment.semanticResult !== "PASS" || graph.coverage.status !== "COMPLETE" || !shouldExecute(containment)) return result("INVALID", "NON_PASS_PROOF", containment);
    return result("VALID", "RECONSTRUCTION_MATCH", containment);
  } catch (error) {
    return result("INVALID", `STRUCTURALLY_INVALID:${error instanceof Error ? error.message : String(error)}`);
  }
}

export function gateAuthenticatedAuthorization({ proof, authorizationAttestation, evidenceAttestation, trustedAuthorizationAuthorities, trustedEvidenceIssuers, verificationTimeUnixSeconds } = {}) {
  const time = { verificationTimeUnixSeconds };
  const verification = verifyAuthorizationProof(proof, time);
  const blocked = (reasonCode, authorizationAuthentication = null, evidenceAuthentication = null) => ({
    gateType: "xguard-authenticated-authorization-gate-v0.1", verification, authorizationAuthentication,
    evidenceAuthentication, reasonCode, disposition: "BLOCK"
  });
  if (verification.status !== "VALID") return blocked("RECONSTRUCTION_NOT_VALID");
  if (authorizationAttestation === undefined || trustedAuthorizationAuthorities === undefined) return blocked("AUTHORIZATION_TRUST_REQUIRED");
  const authorizationAuthentication = verifyAuthorizationAttestation(proof, authorizationAttestation, trustedAuthorizationAuthorities, time);
  if (authorizationAuthentication.status !== "AUTHENTIC") return blocked("AUTHORIZATION_NOT_AUTHENTIC", authorizationAuthentication);
  if (evidenceAttestation === undefined || trustedEvidenceIssuers === undefined) return blocked("EVIDENCE_TRUST_REQUIRED", authorizationAuthentication);
  const evidenceAuthentication = verifyEvidenceAttestation(proof, evidenceAttestation, trustedEvidenceIssuers, time);
  if (evidenceAuthentication.status !== "AUTHENTIC") return blocked("EVIDENCE_NOT_AUTHENTIC", authorizationAuthentication, evidenceAuthentication);
  const wouldExecute = verification.reconstructedContainment?.semanticResult === "PASS" && verification.reconstructedContainment?.coverageStatus === "COMPLETE";
  return {
    gateType: "xguard-authenticated-authorization-gate-v0.1", verification, authorizationAuthentication,
    evidenceAuthentication, reasonCode: wouldExecute ? "AUTHENTICATED_CONTAINMENT_PASS" : "CONTAINMENT_NOT_EXECUTABLE",
    disposition: wouldExecute ? "WOULD_EXECUTE" : "BLOCK"
  };
}

export function gateAuthorization(proof, options = {}) {
  return gateAuthenticatedAuthorization({
    proof,
    authorizationAttestation: options.authorizationAttestation,
    evidenceAttestation: options.evidenceAttestation,
    trustedAuthorizationAuthorities: options.trustedAuthorizationAuthorities,
    trustedEvidenceIssuers: options.trustedEvidenceIssuers,
    verificationTimeUnixSeconds: options.verificationTimeUnixSeconds
  });
}

import {
  AUTHORIZATION_PROFILE,
  INTERFACE_VERSION,
  type AttestationVerifyRequest,
  type AuthorizationManifest,
  type AuthorizeRequest,
  type EvaluationContext,
  type ProposedExecution,
  type SemanticTargetRegistry
} from "./src";

// SYNTHETIC TEST FIXTURES. These sentinel addresses are not wallet identities.
const subject = "0x1111111111111111111111111111111111111111" as const;
const token = "0x2222222222222222222222222222222222222222" as const;
const recipient = "0x3333333333333333333333333333333333333333" as const;

const proposedExecution: ProposedExecution = {
  executionType: "xguard-proposed-execution-v0.1",
  executionKind: "EVM_TRANSACTION",
  chainId: 1,
  from: subject,
  to: token,
  nativeValueWei: "0",
  calldata: "0xa9059cbb"
};

const authorizationManifest = {
  manifestType: "xguard-authorization-manifest-v0.3",
  authorizationId: "synthetic-reference-authorization",
  chainScope: { type: "EVM_CHAIN_ID", chainId: 1 },
  subject,
  action: "ASSET_TRANSFER",
  rootTargetScope: { mode: "EXACT", targets: [token] },
  nestedTargetScope: { mode: "NOT_CONSTRAINED", targets: [] },
  recipientScope: { mode: "EXACT", recipients: [recipient] },
  assetOutflowScope: { mode: "EXACT", assets: [token] },
  approvalPolicy: { mode: "FORBID" },
  operatorPolicy: { mode: "FORBID" },
  validity: { validAfter: "0", validUntil: "4102444800" },
  unknownEffectPolicy: "DENY",
  constraints: [{ constraintType: "MAX_ASSET_OUTFLOW", asset: token, rawAmount: "1000" }]
} as AuthorizationManifest;

const evaluationContext: EvaluationContext = {
  contextType: "xguard-containment-context-v0.1",
  chainId: 1,
  subject,
  evaluatedAtUnixSeconds: "1700000000"
};

const trustedSemanticRegistry = {
  registryType: "xguard-semantic-target-registry-v0.1",
  canonicalization: "xguard-authz-c14n-v1",
  hashAlgorithm: "SHA-256",
  entries: [{ target: token, adapterId: AUTHORIZATION_PROFILE }]
} as SemanticTargetRegistry;

export function syntheticAuthorizeRequest(): AuthorizeRequest {
  return {
    interfaceVersion: INTERFACE_VERSION,
    profile: AUTHORIZATION_PROFILE,
    proposedExecution,
    authorizationManifest,
    evaluationContext,
    trustedSemanticRegistry
  };
}

export function syntheticVerifyRequest(): AttestationVerifyRequest {
  const proofPackage = {
    packageType: "xguard-authorization-proof-package-v0.2",
    proof: { proofType: "xguard-authorization-proof-v0.2" },
    proposedExecution,
    authorizationManifest,
    invariantIR: { irType: "xguard-invariant-ir-v0.3" },
    consequenceGraph: { graphType: "xguard-consequence-graph-v1" },
    semanticTargetBinding: { bindingType: "xguard-semantic-target-binding-v0.1" },
    evaluationContext,
    containmentResult: { resultType: "xguard-containment-result-v0.3" }
  };

  return {
    interfaceVersion: INTERFACE_VERSION,
    artifactKind: "AUTHORIZATION_ATTESTATION_PACKAGE",
    profile: AUTHORIZATION_PROFILE,
    package: {
      packageType: "xguard-authorization-attestation-package-v0.2",
      authorizationProofPackage: proofPackage,
      attestation: { payload: { attestationType: "xguard-authorization-attestation-v0.2" } }
    },
    trustedSemanticRegistry,
    trustedKeySetOrBundle: { keySetType: "synthetic-test-key-set" },
    verificationTime: "1700000000",
    verificationContext: {
      contextType: "xguard-authorization-attestation-verification-context-v0.1",
      verificationTime: "1700000000",
      expectedEnvironment: "TEST",
      expectedIssuerId: "synthetic-test-issuer"
    }
  } as AttestationVerifyRequest;
}

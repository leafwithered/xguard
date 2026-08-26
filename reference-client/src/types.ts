export const INTERFACE_VERSION = "xguard-api-sdk-spec-v0.1-draft" as const;
export const AUTHORIZATION_PROFILE = "ERC20_TRANSFER_EXACT_V01" as const;

export type InterfaceVersion = typeof INTERFACE_VERSION;
export type AuthorizationProfile = typeof AUTHORIZATION_PROFILE;
export type AuthorizationDecision = "PASS" | "VIOLATION" | "UNDETERMINED";
export type VerificationStatus = "VALID" | "INVALID" | "UNSUPPORTED";
export type ReasonCode = string;
export type Uint64Decimal = string;
export type Uint256Decimal = string;
export type Address = `0x${string}`;
export type HexBytes = `0x${string}`;
export type Fingerprint = `sha256:${string}`;
export type JsonObject = Readonly<Record<string, unknown>>;

export interface ProposedExecution {
  readonly executionType: "xguard-proposed-execution-v0.1";
  readonly executionKind: "EVM_TRANSACTION";
  readonly chainId: number;
  readonly from: Address;
  readonly to: Address;
  readonly nativeValueWei: Uint256Decimal;
  readonly calldata: HexBytes;
}

export interface AuthorizationManifest extends JsonObject {
  readonly manifestType: "xguard-authorization-manifest-v0.3";
  readonly authorizationId: string;
  readonly chainScope: Readonly<{ type: "EVM_CHAIN_ID"; chainId: number }>;
  readonly subject: Address;
  readonly action: "SWAP" | "ASSET_TRANSFER" | "APPROVAL" | "WRAP" | "UNWRAP" | "CONTRACT_CALL";
  readonly rootTargetScope: JsonObject;
  readonly nestedTargetScope: JsonObject;
  readonly recipientScope: JsonObject;
  readonly assetOutflowScope: JsonObject;
  readonly approvalPolicy: JsonObject;
  readonly operatorPolicy: JsonObject;
  readonly validity: Readonly<{ validAfter: Uint64Decimal; validUntil: Uint64Decimal }>;
  readonly unknownEffectPolicy: "DENY" | "REQUIRE_REVIEW";
  readonly constraints: ReadonlyArray<JsonObject>;
}

export interface EvaluationContext {
  readonly contextType: "xguard-containment-context-v0.1";
  readonly chainId: number | null;
  readonly subject: Address | null;
  readonly evaluatedAtUnixSeconds: Uint64Decimal | null;
}

export interface SemanticTargetRegistry extends JsonObject {
  readonly registryType: "xguard-semantic-target-registry-v0.1";
  readonly canonicalization: "xguard-authz-c14n-v1";
  readonly hashAlgorithm: "SHA-256";
  readonly entries: ReadonlyArray<JsonObject>;
}

export interface AuthorizationProofPackage extends JsonObject {
  readonly packageType: "xguard-authorization-proof-package-v0.2";
  readonly proof: Readonly<{ proofType: "xguard-authorization-proof-v0.2" } & JsonObject>;
}

export interface AuthorizationAttestationPackage extends JsonObject {
  readonly packageType: "xguard-authorization-attestation-package-v0.2";
  readonly authorizationProofPackage: AuthorizationProofPackage;
  readonly attestation: JsonObject;
}

export interface AuthorizeRequest {
  readonly interfaceVersion: InterfaceVersion;
  readonly profile: AuthorizationProfile;
  readonly proposedExecution: ProposedExecution;
  readonly authorizationManifest: AuthorizationManifest;
  readonly evaluationContext: EvaluationContext;
  readonly trustedSemanticRegistry: SemanticTargetRegistry;
}

export interface ProofVerifyRequest {
  readonly interfaceVersion: InterfaceVersion;
  readonly artifactKind: "AUTHORIZATION_PROOF_PACKAGE";
  readonly profile: AuthorizationProfile;
  readonly package: AuthorizationProofPackage;
  readonly trustedSemanticRegistry: SemanticTargetRegistry;
  readonly verificationTime: Uint64Decimal;
}

export interface AttestationVerifyRequest {
  readonly interfaceVersion: InterfaceVersion;
  readonly artifactKind: "AUTHORIZATION_ATTESTATION_PACKAGE";
  readonly profile: AuthorizationProfile;
  readonly package: AuthorizationAttestationPackage;
  readonly trustedSemanticRegistry: SemanticTargetRegistry;
  readonly trustedKeySetOrBundle: JsonObject;
  readonly verificationTime: Uint64Decimal;
  readonly verificationContext: Readonly<{
    contextType: "xguard-authorization-attestation-verification-context-v0.1";
    verificationTime: Uint64Decimal;
    expectedEnvironment: "TEST" | "DEVELOPMENT" | "STAGING" | "PRODUCTION";
    expectedIssuerId: string;
  }>;
}

export type VerifyRequest = ProofVerifyRequest | AttestationVerifyRequest;

export interface ProtocolVersions {
  readonly proposedExecution: "xguard-proposed-execution-v0.1";
  readonly authorizationManifest: "xguard-authorization-manifest-v0.3";
  readonly invariantIR: "xguard-invariant-ir-v0.3";
  readonly consequenceGraph: "xguard-consequence-graph-v1";
  readonly evaluationContext: "xguard-containment-context-v0.1";
  readonly containmentResult: "xguard-containment-result-v0.3";
  readonly semanticTargetRegistry: "xguard-semantic-target-registry-v0.1";
  readonly semanticTargetBinding: "xguard-semantic-target-binding-v0.1";
  readonly semanticCompilerProfile: "xguard-proof-semantic-compiler-erc20-transfer-exact-v0.1";
  readonly semanticAdapter: "ERC20_TRANSFER_EXACT_V01";
  readonly authorizationProof: "xguard-authorization-proof-v0.2";
  readonly authorizationAttestation: "xguard-authorization-attestation-v0.2";
  readonly runtimeCredential: "xguard-safe-runtime-credential-v0.2";
}

export interface AuthorizeResponse extends JsonObject {
  readonly interfaceVersion: InterfaceVersion;
  readonly decision: AuthorizationDecision;
  readonly profile: AuthorizationProfile;
  readonly reasonCodes: ReadonlyArray<ReasonCode>;
  readonly protocolVersions: ProtocolVersions;
  readonly evidence: Readonly<{ containment: AuthorizationDecision } & JsonObject>;
  readonly artifacts: Readonly<{
    proof: Readonly<{ status: string } & JsonObject>;
    attestation: Readonly<{ status: string } & JsonObject>;
    runtimeCredential: Readonly<{ status: string } & JsonObject>;
  }>;
  readonly explanation: string;
}

interface VerifyResponseBase extends JsonObject {
  readonly interfaceVersion: InterfaceVersion;
  readonly profile: AuthorizationProfile;
  readonly component: string | null;
  readonly path: string | null;
  readonly protocolVersions: ProtocolVersions;
  readonly explanation: string;
}

export interface ValidVerifyResponse extends VerifyResponseBase {
  readonly status: "VALID";
  readonly containment: "PASS";
  readonly reasonCode: "VALID";
  readonly fingerprints: Readonly<Record<string, Fingerprint>>;
}

export interface NonValidVerifyResponse extends VerifyResponseBase {
  readonly status: "INVALID" | "UNSUPPORTED";
  readonly containment: AuthorizationDecision | null;
  readonly reasonCode: ReasonCode;
  readonly fingerprints: null;
}

export type VerifyResponse = ValidVerifyResponse | NonValidVerifyResponse;

// Logical reference only. This client does not decode or verify the canonical 609-byte runtime wire.
export interface RuntimeCredentialLogicalReference extends JsonObject {
  readonly protocol: "xguard-safe-runtime-credential-v0.2";
  readonly safeNonce: Uint256Decimal;
  readonly issuedAt: Uint64Decimal;
  readonly validUntil: Uint64Decimal;
}

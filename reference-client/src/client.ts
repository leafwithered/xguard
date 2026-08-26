import {
  MalformedReferenceRequestError,
  MalformedReferenceResponseError,
  ReferenceTransportError,
  UnsupportedReferenceVersionError
} from "./errors";
import type { XGuardTransport } from "./transport";
import {
  AUTHORIZATION_PROFILE,
  INTERFACE_VERSION,
  type AuthorizeRequest,
  type AuthorizeResponse,
  type AuthorizationDecision,
  type JsonObject,
  type ProtocolVersions,
  type VerificationStatus,
  type VerifyRequest,
  type VerifyResponse
} from "./types";

const AUTHORIZATION_DECISIONS = new Set<AuthorizationDecision>(["PASS", "VIOLATION", "UNDETERMINED"]);
const VERIFICATION_STATUSES = new Set<VerificationStatus>(["VALID", "INVALID", "UNSUPPORTED"]);
const CONTAINMENT_VALUES = new Set<AuthorizationDecision | null>(["PASS", "VIOLATION", "UNDETERMINED", null]);
const DECIMAL_PATTERN = /^(0|[1-9][0-9]*)$/u;
const REASON_PATTERN = /^[A-Z][A-Z0-9_]{0,127}$/u;
const FINGERPRINT_PATTERN = /^sha256:[0-9a-f]{64}$/u;

const EXPECTED_PROTOCOL_VERSIONS: ProtocolVersions = {
  proposedExecution: "xguard-proposed-execution-v0.1",
  authorizationManifest: "xguard-authorization-manifest-v0.3",
  invariantIR: "xguard-invariant-ir-v0.3",
  consequenceGraph: "xguard-consequence-graph-v1",
  evaluationContext: "xguard-containment-context-v0.1",
  containmentResult: "xguard-containment-result-v0.3",
  semanticTargetRegistry: "xguard-semantic-target-registry-v0.1",
  semanticTargetBinding: "xguard-semantic-target-binding-v0.1",
  semanticCompilerProfile: "xguard-proof-semantic-compiler-erc20-transfer-exact-v0.1",
  semanticAdapter: "ERC20_TRANSFER_EXACT_V01",
  authorizationProof: "xguard-authorization-proof-v0.2",
  authorizationAttestation: "xguard-authorization-attestation-v0.2",
  runtimeCredential: "xguard-safe-runtime-credential-v0.2"
};

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireObject(value: unknown, label: string, response = false): Record<string, unknown> {
  if (!isObject(value)) {
    const ErrorType = response ? MalformedReferenceResponseError : MalformedReferenceRequestError;
    throw new ErrorType(`${label} must be an object`);
  }
  return value;
}

function requireExactKeys(value: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  const unknown = Object.keys(value).filter((key) => !allowedSet.has(key));
  const missing = allowed.filter((key) => !Object.hasOwn(value, key));
  if (missing.length > 0 || unknown.length > 0) {
    throw new MalformedReferenceRequestError(`${label} has missing [${missing.join(", ")}] or unknown [${unknown.join(", ")}] fields`);
  }
}

function requireCurrentInterfaceVersion(value: unknown, label: string): void {
  if (value !== INTERFACE_VERSION) throw new UnsupportedReferenceVersionError(`${label} must be ${INTERFACE_VERSION}; received ${String(value)}`);
}

function requireCurrentIdentity(value: unknown, expected: string, label: string): void {
  if (value !== expected) throw new UnsupportedReferenceVersionError(`${label} must be ${expected}; received ${String(value)}`);
}

function requireDecimal(value: unknown, label: string): void {
  if (typeof value !== "string" || !DECIMAL_PATTERN.test(value)) throw new MalformedReferenceRequestError(`${label} must be a canonical decimal string`);
}

function validateRegistry(value: unknown, label: string): void {
  const registry = requireObject(value, label);
  requireCurrentIdentity(registry.registryType, "xguard-semantic-target-registry-v0.1", `${label}.registryType`);
  if (!Array.isArray(registry.entries) || registry.entries.length === 0) throw new MalformedReferenceRequestError(`${label}.entries must be a non-empty array`);
}

function validateAuthorizeRequest(request: AuthorizeRequest): void {
  const value = requireObject(request, "AuthorizeRequest");
  requireExactKeys(value, ["interfaceVersion", "profile", "proposedExecution", "authorizationManifest", "evaluationContext", "trustedSemanticRegistry"], "AuthorizeRequest");
  requireCurrentInterfaceVersion(value.interfaceVersion, "AuthorizeRequest.interfaceVersion");
  requireCurrentIdentity(value.profile, AUTHORIZATION_PROFILE, "AuthorizeRequest.profile");

  const execution = requireObject(value.proposedExecution, "AuthorizeRequest.proposedExecution");
  requireCurrentIdentity(execution.executionType, "xguard-proposed-execution-v0.1", "proposedExecution.executionType");
  if (execution.executionKind !== "EVM_TRANSACTION" || !Number.isSafeInteger(execution.chainId)) throw new MalformedReferenceRequestError("proposedExecution kind or chainId is malformed");
  requireDecimal(execution.nativeValueWei, "proposedExecution.nativeValueWei");

  const manifest = requireObject(value.authorizationManifest, "AuthorizeRequest.authorizationManifest");
  requireCurrentIdentity(manifest.manifestType, "xguard-authorization-manifest-v0.3", "authorizationManifest.manifestType");
  const validity = requireObject(manifest.validity, "authorizationManifest.validity");
  requireDecimal(validity.validAfter, "authorizationManifest.validity.validAfter");
  requireDecimal(validity.validUntil, "authorizationManifest.validity.validUntil");
  if (!Array.isArray(manifest.constraints)) throw new MalformedReferenceRequestError("authorizationManifest.constraints must be an array");
  for (const [index, constraintValue] of manifest.constraints.entries()) {
    const constraint = requireObject(constraintValue, `authorizationManifest.constraints[${index}]`);
    if (Object.hasOwn(constraint, "rawAmount")) requireDecimal(constraint.rawAmount, `authorizationManifest.constraints[${index}].rawAmount`);
  }

  const context = requireObject(value.evaluationContext, "AuthorizeRequest.evaluationContext");
  requireCurrentIdentity(context.contextType, "xguard-containment-context-v0.1", "evaluationContext.contextType");
  if (context.evaluatedAtUnixSeconds !== null) requireDecimal(context.evaluatedAtUnixSeconds, "evaluationContext.evaluatedAtUnixSeconds");
  validateRegistry(value.trustedSemanticRegistry, "AuthorizeRequest.trustedSemanticRegistry");
}

function validateProofPackage(value: unknown, label: string): void {
  const packageValue = requireObject(value, label);
  requireCurrentIdentity(packageValue.packageType, "xguard-authorization-proof-package-v0.2", `${label}.packageType`);
  const proof = requireObject(packageValue.proof, `${label}.proof`);
  requireCurrentIdentity(proof.proofType, "xguard-authorization-proof-v0.2", `${label}.proof.proofType`);
  const execution = requireObject(packageValue.proposedExecution, `${label}.proposedExecution`);
  requireCurrentIdentity(execution.executionType, "xguard-proposed-execution-v0.1", `${label}.proposedExecution.executionType`);
  const manifest = requireObject(packageValue.authorizationManifest, `${label}.authorizationManifest`);
  requireCurrentIdentity(manifest.manifestType, "xguard-authorization-manifest-v0.3", `${label}.authorizationManifest.manifestType`);
  const invariantIR = requireObject(packageValue.invariantIR, `${label}.invariantIR`);
  requireCurrentIdentity(invariantIR.irType, "xguard-invariant-ir-v0.3", `${label}.invariantIR.irType`);
  const graph = requireObject(packageValue.consequenceGraph, `${label}.consequenceGraph`);
  requireCurrentIdentity(graph.graphType, "xguard-consequence-graph-v1", `${label}.consequenceGraph.graphType`);
  const binding = requireObject(packageValue.semanticTargetBinding, `${label}.semanticTargetBinding`);
  requireCurrentIdentity(binding.bindingType, "xguard-semantic-target-binding-v0.1", `${label}.semanticTargetBinding.bindingType`);
  const context = requireObject(packageValue.evaluationContext, `${label}.evaluationContext`);
  requireCurrentIdentity(context.contextType, "xguard-containment-context-v0.1", `${label}.evaluationContext.contextType`);
  const containment = requireObject(packageValue.containmentResult, `${label}.containmentResult`);
  requireCurrentIdentity(containment.resultType, "xguard-containment-result-v0.3", `${label}.containmentResult.resultType`);
}

function validateVerifyRequest(request: VerifyRequest): void {
  const value = requireObject(request, "VerifyRequest");
  requireCurrentInterfaceVersion(value.interfaceVersion, "VerifyRequest.interfaceVersion");
  requireCurrentIdentity(value.profile, AUTHORIZATION_PROFILE, "VerifyRequest.profile");
  requireDecimal(value.verificationTime, "VerifyRequest.verificationTime");
  validateRegistry(value.trustedSemanticRegistry, "VerifyRequest.trustedSemanticRegistry");

  if (value.artifactKind === "AUTHORIZATION_PROOF_PACKAGE") {
    requireExactKeys(value, ["interfaceVersion", "artifactKind", "profile", "package", "trustedSemanticRegistry", "verificationTime"], "ProofVerifyRequest");
    validateProofPackage(value.package, "ProofVerifyRequest.package");
    return;
  }
  if (value.artifactKind === "AUTHORIZATION_ATTESTATION_PACKAGE") {
    requireExactKeys(value, ["interfaceVersion", "artifactKind", "profile", "package", "trustedSemanticRegistry", "trustedKeySetOrBundle", "verificationTime", "verificationContext"], "AttestationVerifyRequest");
    const packageValue = requireObject(value.package, "AttestationVerifyRequest.package");
    requireCurrentIdentity(packageValue.packageType, "xguard-authorization-attestation-package-v0.2", "AttestationVerifyRequest.package.packageType");
    validateProofPackage(packageValue.authorizationProofPackage, "AttestationVerifyRequest.package.authorizationProofPackage");
    const attestation = requireObject(packageValue.attestation, "AttestationVerifyRequest.package.attestation");
    const payload = requireObject(attestation.payload, "AttestationVerifyRequest.package.attestation.payload");
    requireCurrentIdentity(payload.attestationType, "xguard-authorization-attestation-v0.2", "AttestationVerifyRequest.package.attestation.payload.attestationType");
    const context = requireObject(value.verificationContext, "AttestationVerifyRequest.verificationContext");
    requireCurrentIdentity(context.contextType, "xguard-authorization-attestation-verification-context-v0.1", "verificationContext.contextType");
    requireDecimal(context.verificationTime, "verificationContext.verificationTime");
    if (context.verificationTime !== value.verificationTime) throw new MalformedReferenceRequestError("verificationTime must equal verificationContext.verificationTime");
    return;
  }
  throw new MalformedReferenceRequestError(`Unknown VerifyRequest.artifactKind ${String(value.artifactKind)}`);
}

function validateResponseEnvelope(value: Record<string, unknown>, label: string): void {
  requireCurrentInterfaceVersion(value.interfaceVersion, `${label}.interfaceVersion`);
  requireCurrentIdentity(value.profile, AUTHORIZATION_PROFILE, `${label}.profile`);
  if (typeof value.explanation !== "string" || value.explanation.length === 0) throw new MalformedReferenceResponseError(`${label}.explanation must be non-empty`);

  const versions = requireObject(value.protocolVersions, `${label}.protocolVersions`, true);
  const expectedKeys = Object.keys(EXPECTED_PROTOCOL_VERSIONS) as Array<keyof ProtocolVersions>;
  const unknownKeys = Object.keys(versions).filter((key) => !expectedKeys.includes(key as keyof ProtocolVersions));
  const missingKeys = expectedKeys.filter((key) => !Object.hasOwn(versions, key));
  if (unknownKeys.length > 0 || missingKeys.length > 0) throw new UnsupportedReferenceVersionError(`${label}.protocolVersions is not the supported closed set`);
  for (const key of expectedKeys) requireCurrentIdentity(versions[key], EXPECTED_PROTOCOL_VERSIONS[key], `${label}.protocolVersions.${key}`);
}

function parseAuthorizeResponse(raw: unknown): AuthorizeResponse {
  const value = requireObject(raw, "AuthorizeResponse", true);
  validateResponseEnvelope(value, "AuthorizeResponse");
  if (!AUTHORIZATION_DECISIONS.has(value.decision as AuthorizationDecision)) throw new MalformedReferenceResponseError(`Unknown authorization decision ${String(value.decision)}`);
  if (!Array.isArray(value.reasonCodes) || value.reasonCodes.some((code) => typeof code !== "string" || !REASON_PATTERN.test(code))) throw new MalformedReferenceResponseError("AuthorizeResponse.reasonCodes is malformed");
  const evidence = requireObject(value.evidence, "AuthorizeResponse.evidence", true);
  if (evidence.containment !== value.decision) throw new MalformedReferenceResponseError("AuthorizeResponse evidence does not match decision");
  const artifacts = requireObject(value.artifacts, "AuthorizeResponse.artifacts", true);
  const proof = requireObject(artifacts.proof, "AuthorizeResponse.artifacts.proof", true);
  const attestation = requireObject(artifacts.attestation, "AuthorizeResponse.artifacts.attestation", true);
  const runtimeCredential = requireObject(artifacts.runtimeCredential, "AuthorizeResponse.artifacts.runtimeCredential", true);
  if (!["REFERENCE", "NOT_PRODUCED"].includes(String(proof.status))) throw new MalformedReferenceResponseError("AuthorizeResponse Proof status is unknown");
  if (attestation.status !== "NOT_PRODUCED" || runtimeCredential.status !== "NOT_PRODUCED") throw new MalformedReferenceResponseError("Reference authorize must not issue Attestation or Runtime Credential");
  if (value.decision !== "PASS" && proof.status !== "NOT_PRODUCED") throw new MalformedReferenceResponseError("Only PASS may produce or reference a Proof");
  return value as unknown as AuthorizeResponse;
}

function parseVerifyResponse(raw: unknown): VerifyResponse {
  const value = requireObject(raw, "VerifyResponse", true);
  validateResponseEnvelope(value, "VerifyResponse");
  if (!VERIFICATION_STATUSES.has(value.status as VerificationStatus)) throw new MalformedReferenceResponseError(`Unknown verification status ${String(value.status)}`);
  if (!CONTAINMENT_VALUES.has(value.containment as AuthorizationDecision | null)) throw new MalformedReferenceResponseError(`Unknown verification containment ${String(value.containment)}`);
  if (typeof value.reasonCode !== "string" || !REASON_PATTERN.test(value.reasonCode)) throw new MalformedReferenceResponseError("VerifyResponse.reasonCode is malformed");
  if (!(typeof value.component === "string" || value.component === null) || !(typeof value.path === "string" || value.path === null)) throw new MalformedReferenceResponseError("VerifyResponse component/path is malformed");
  if (value.status === "VALID") {
    if (value.containment !== "PASS" || value.reasonCode !== "VALID" || !isObject(value.fingerprints)) throw new MalformedReferenceResponseError("VALID requires PASS containment, VALID reason, and fingerprints");
    if (Object.values(value.fingerprints).some((fingerprint) => typeof fingerprint !== "string" || !FINGERPRINT_PATTERN.test(fingerprint))) throw new MalformedReferenceResponseError("VALID fingerprints are malformed");
  } else if (value.fingerprints !== null) {
    throw new MalformedReferenceResponseError("Non-VALID verification must not expose verified fingerprints");
  }
  if (value.containment === "UNDETERMINED" && (value.status !== "INVALID" || value.reasonCode !== "CONTAINMENT_UNDETERMINED")) {
    throw new MalformedReferenceResponseError("Containment UNDETERMINED must map to INVALID/CONTAINMENT_UNDETERMINED");
  }
  return value as unknown as VerifyResponse;
}

export interface XGuardReferenceClientOptions {
  readonly transport: XGuardTransport;
}

export class XGuardReferenceClient {
  readonly #transport: XGuardTransport;

  constructor(options: XGuardReferenceClientOptions) {
    if (!options?.transport) throw new MalformedReferenceRequestError("A transport is required");
    this.#transport = options.transport;
  }

  async authorize(request: AuthorizeRequest): Promise<AuthorizeResponse> {
    validateAuthorizeRequest(request);
    try {
      return parseAuthorizeResponse(await this.#transport.authorize(request));
    } catch (error) {
      if (error instanceof MalformedReferenceResponseError || error instanceof UnsupportedReferenceVersionError || error instanceof ReferenceTransportError) throw error;
      throw new ReferenceTransportError("Fixture/reference authorize transport failed", { cause: error });
    }
  }

  async verify(request: VerifyRequest): Promise<VerifyResponse> {
    validateVerifyRequest(request);
    try {
      return parseVerifyResponse(await this.#transport.verify(request));
    } catch (error) {
      if (error instanceof MalformedReferenceResponseError || error instanceof UnsupportedReferenceVersionError || error instanceof ReferenceTransportError) throw error;
      throw new ReferenceTransportError("Fixture/reference verify transport failed", { cause: error });
    }
  }
}

export function shouldExecute(result: Pick<AuthorizeResponse, "decision">): boolean {
  return result.decision === "PASS";
}

export function isValidVerification(result: Pick<VerifyResponse, "status" | "containment">): boolean {
  return result.status === "VALID" && result.containment === "PASS";
}

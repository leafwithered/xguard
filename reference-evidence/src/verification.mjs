import { sign, verify } from "node:crypto";
import { signedBytes } from "../../reference-trust/src/model.mjs";
import { fingerprint, canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder } from "../../reference-adapters/src/builder.mjs";
import { decodeV3ExactInputSingle } from "../../reference-adapters/src/abi.mjs";
import { generateAuthorizationProof } from "../../reference-proof/src/generator.mjs";
import { verifyAuthorizationProof } from "../../reference-verifier/src/verifier.mjs";
import { rawEvidenceFingerprint, validateRawEvidence } from "./model.mjs";
import { toReferenceEvidence } from "./provider.mjs";

const DOMAIN = "EFFECTBIND_LOCAL_EVM_PROOF_V1";
const same = (a, b) => canonicalJSONString(a) === canonicalJSONString(b);

// This verifier re-reads observations from an independently selected LOCAL node.
// It is neither an Ethereum light client nor a production RPC attestation.
export async function verifyObservedBundle(bundle, { provider, expectedTransactionHash, expectedBlockHash, maxBlockLag = 0 } = {}) {
  validateRawEvidence(bundle);
  if (!Number.isSafeInteger(maxBlockLag) || maxBlockLag < 0) throw new Error("invalid freshness policy");
  if (bundle.transactionHash !== expectedTransactionHash || bundle.post.block.hash !== expectedBlockHash) throw new Error("external transaction/block binding mismatch");
  if (Number(BigInt(await provider.rpc("eth_chainId"))) !== bundle.request.chainId) throw new Error("chain mismatch");
  const executionBlock = await provider.rpc("eth_getBlockByHash", [bundle.post.block.hash, false]);
  if (!executionBlock || !same(executionBlock.transactions, [bundle.transactionHash])) throw new Error("execution block is not isolated");
  const latest = await provider.block();
  const lag = BigInt(latest.number) - BigInt(bundle.post.block.number);
  if (lag < 0n || lag > BigInt(maxBlockLag)) throw new Error("stale evidence");
  for (const observation of [bundle.pre, bundle.post]) {
    const pinned = await provider.block(`0x${BigInt(observation.block.number).toString(16)}`);
    if (!same(pinned, observation.block)) throw new Error("canonical block mismatch");
    const rebuilt = await provider.observe({ ...bundle.request, block: pinned });
    if (!same(rebuilt, observation)) throw new Error("independent state observation mismatch");
  }
  if (!same(await provider.rpc("eth_getTransactionByHash", [bundle.transactionHash]), bundle.transaction)) throw new Error("transaction mismatch");
  if (!same(await provider.rpc("eth_getTransactionReceipt", [bundle.transactionHash]), bundle.receipt)) throw new Error("receipt mismatch");
  const canonicalPost = await provider.block(`0x${BigInt(bundle.post.block.number).toString(16)}`);
  if (!same(canonicalPost, bundle.post.block)) throw new Error("block changed during verification");
  return true;
}

export function compareGraphWithObservations(graph, bundle) {
  if (graph.coverage.status !== "COMPLETE" || bundle.coverage.status !== "COMPLETE" || bundle.receipt.status !== "0x1") return { result: "INCOMPLETE", reasons: ["COVERAGE_OR_REVERT"] };
  const decoded = decodeV3ExactInputSingle(bundle.request.data);
  const input = BigInt(bundle.pre.inputBalance) - BigInt(bundle.post.inputBalance);
  const output = BigInt(bundle.post.outputBalance) - BigInt(bundle.pre.outputBalance);
  const before = BigInt(bundle.pre.allowance);
  const expectedAfter = before === (1n << 256n) - 1n ? before : before - BigInt(decoded.amountIn);
  const out = graph.nodes.filter(n => n.effectType === "ASSET_OUTFLOW");
  const inflow = graph.nodes.filter(n => n.effectType === "ASSET_INFLOW");
  const allowance = graph.nodes.filter(n => n.effectType === "ALLOWANCE_CHANGE");
  const reasons = [];
  if (input !== BigInt(decoded.amountIn) || output !== input * 2n || BigInt(bundle.post.allowance) !== expectedAfter) reasons.push("PINNED_FIXTURE_PREDICTION_MISMATCH");
  if (out.length !== 1 || out[0].asset.address !== bundle.request.inputToken || out[0].from !== bundle.request.sender || out[0].to !== bundle.request.target || out[0].rawAmount !== input.toString()) reasons.push("OUTFLOW_MISMATCH");
  if (inflow.length !== 1 || inflow[0].asset.address !== bundle.request.outputToken || inflow[0].from !== bundle.request.target || inflow[0].to !== bundle.request.recipient || inflow[0].rawAmount !== output.toString()) reasons.push("INFLOW_MISMATCH");
  if (allowance.length !== 1 || allowance[0].owner !== bundle.request.sender || allowance[0].spender !== bundle.request.allowanceSpender || allowance[0].asset.address !== bundle.request.inputToken || allowance[0].beforeRawAmount !== bundle.pre.allowance || allowance[0].afterRawAmount !== bundle.post.allowance) reasons.push("ALLOWANCE_MISMATCH");
  if (graph.nodes.length !== 3 || graph.rootTarget !== bundle.request.target || graph.chainId !== bundle.request.chainId) reasons.push("UNEXPECTED_EFFECT_OR_TARGET");
  return { result: reasons.length ? "MISMATCH" : "MATCH", reasons, observed: { input: input.toString(), output: output.toString(), allowanceBefore: bundle.pre.allowance, allowanceAfter: bundle.post.allowance } };
}

export async function evaluateObservedExecution({ raw, inputs, trustedProfile, observationPolicy }) {
  try {
    await verifyObservedBundle(raw, observationPolicy);
    if (inputs.evaluationContext.evaluatedAtUnixSeconds !== raw.post.block.timestamp) throw new Error("evaluation must bind observed execution time");
    const rebuilt = toReferenceEvidence(raw, inputs.proposedExecution, trustedProfile);
    const sources = { ...inputs, executionEvidence: rebuilt.evidence };
    const result = evaluateAuthorization({ manifest: inputs.manifest, proposedExecution: inputs.proposedExecution, stateContext: rebuilt.evidence, evaluationContext: inputs.evaluationContext, consequenceBuilder: new ReferenceEvmConsequenceBuilder(inputs.semanticRegistry.entries) });
    const differential = compareGraphWithObservations(result.graph, raw);
    return { decision: differential.result === "MATCH" ? result.containment.semanticResult : "UNDETERMINED", differential, result, sources };
  } catch (error) {
    return { decision: "UNDETERMINED", differential: { result: "INCOMPLETE", reasons: [error.message] } };
  }
}

export async function createObservedProof({ raw, inputs, trustedProfile, observationPolicy, issuerId, privateKey }) {
  const evaluation = await evaluateObservedExecution({ raw, inputs, trustedProfile, observationPolicy });
  if (evaluation.decision !== "PASS") throw new Error(`NOT_ELIGIBLE:${evaluation.decision}`);
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("Ed25519 issuer key required");
  const body = { type: "effectbind-observed-proof-v1", issuerId, raw, rawFingerprint: rawEvidenceFingerprint(raw), profileFingerprint: fingerprint(trustedProfile), proof: generateAuthorizationProof(evaluation.sources) };
  return { body, signature: sign(null, signedBytes(DOMAIN, body), privateKey).toString("base64url") };
}

export async function verifyObservedProof(envelope, { trustedIssuers, trustedProfile, observationPolicy, expectedManifestFingerprint, expectedExecutionFingerprint, expectedRegistryFingerprint, verificationTimeUnixSeconds } = {}) {
  try {
    const { body, signature } = envelope;
    if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/u.test(signature) || Buffer.from(signature, "base64url").toString("base64url") !== signature) throw new Error("noncanonical signature");
    const key = trustedIssuers.get(body.issuerId);
    if (!key || key.asymmetricKeyType !== "ed25519" || !verify(null, signedBytes(DOMAIN, body), key, Buffer.from(signature, "base64url"))) throw new Error("untrusted issuer or signature");
    if (body.type !== "effectbind-observed-proof-v1" || body.profileFingerprint !== fingerprint(trustedProfile) || body.rawFingerprint !== rawEvidenceFingerprint(body.raw)) throw new Error("evidence/profile fingerprint mismatch");
    const inputs = body.proof.proofBody.sourceInputs;
    if (fingerprint(inputs.manifest) !== expectedManifestFingerprint || fingerprint(inputs.proposedExecution) !== expectedExecutionFingerprint || fingerprint(inputs.semanticRegistry) !== expectedRegistryFingerprint) throw new Error("external authorization/execution/registry binding mismatch");
    const evaluation = await evaluateObservedExecution({ raw: body.raw, inputs, trustedProfile, observationPolicy });
    if (evaluation.decision !== "PASS" || !same(evaluation.sources.executionEvidence, inputs.executionEvidence)) throw new Error("raw reconstruction not authorized");
    const independent = verifyAuthorizationProof(body.proof, { verificationTimeUnixSeconds });
    if (independent.status !== "VALID") throw new Error(independent.reasonCode);
    return { status: "VALID", decision: "PASS", differential: evaluation.differential, executionDisposition: "OBSERVATION_ONLY" };
  } catch (error) { return { status: "INVALID", decision: "UNDETERMINED", reason: error.message, executionDisposition: "BLOCK" }; }
}

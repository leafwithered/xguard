import assert from "node:assert/strict";
import test from "node:test";
import { generateAuthorizationProof } from "../src/index.mjs";
import { gateAuthorization, verifyAuthorizationProof } from "../../reference-verifier/src/index.mjs";
import { ADDRESSES, proofInputs } from "../examples/fixtures.mjs";

const maximum = ((1n << 256n) - 1n).toString(10);
const mutations = [
  ["Manifest", (p) => { p.proofBody.sourceInputs.manifest.authorizationId = "substituted"; }],
  ["proof authorization ID", (p) => { p.proofBody.authorizationId = "substituted"; }],
  ["IR", (p) => { p.proofBody.derivedArtifacts.invariantIR.authorizationId = "substituted"; }],
  ["execution calldata", (p) => { p.proofBody.sourceInputs.proposedExecution.calls[0].data = p.proofBody.sourceInputs.proposedExecution.calls[0].data.replace("251c", "251d"); }],
  ["call target", (p) => { p.proofBody.sourceInputs.proposedExecution.calls[0].to = ADDRESSES.routerV3; }],
  ["call value", (p) => { p.proofBody.sourceInputs.proposedExecution.calls[0].value = "1"; }],
  ["execution ordering", (p) => { p.proofBody.sourceInputs.proposedExecution.calls[0].order = 1; }],
  ["balance evidence", (p) => { p.proofBody.sourceInputs.executionEvidence.calls[0].balanceDeltas[0].rawAmount = "9499"; }],
  ["allowance before", (p) => { p.proofBody.sourceInputs.executionEvidence.calls[0].allowanceObservations[0].beforeRawAmount = "1"; }],
  ["allowance after", (p) => { p.proofBody.sourceInputs.executionEvidence.calls[0].allowanceObservations[0].afterRawAmount = maximum; }],
  ["Permit2 evidence", (p) => { p.proofBody.sourceInputs.executionEvidence.calls[0].permit2Observations.push({ order: 0, owner: ADDRESSES.treasury, token: ADDRESSES.usdc, spender: ADDRESSES.spender, amount: "1", expiration: "400", nonceBefore: "0", nonceAfter: "1" }); }],
  ["graph node", (p) => { p.proofBody.derivedArtifacts.consequenceGraph.nodes[0].rawAmount = "9499"; }],
  ["containment decision", (p) => { p.proofBody.derivedArtifacts.containmentResult.semanticResult = "VIOLATION"; }],
  ["finding", (p) => { p.proofBody.derivedArtifacts.containmentResult.findings[0].reasonCode = "FORGED"; }],
  ["profile", (p) => { p.proofBody.semanticBindings.profiles[0] = "ERC20_TRANSFER_V01"; }],
  ["adapter version", (p) => { p.proofBody.semanticBindings.adapters[0].adapterVersion = "9.9.9"; }],
  ["registry adapter version", (p) => { p.proofBody.sourceInputs.semanticRegistry.entries.find((e) => e.target === ADDRESSES.routerV2).adapterVersion = "9.9.9"; }],
  ["registry fingerprint", (p) => { p.proofBody.componentFingerprints.semanticRegistry = `sha256:${"0".repeat(64)}`; }],
  ["runtime code hash", (p) => { p.proofBody.sourceInputs.semanticRegistry.entries.find((e) => e.target === ADDRESSES.routerV2).runtimeCodeHash = `0x${"ff".repeat(32)}`; }],
  ["registry profile", (p) => { p.proofBody.sourceInputs.semanticRegistry.entries.find((e) => e.target === ADDRESSES.routerV2).profile = "ERC20_TRANSFER_V01"; }],
  ["evaluation time", (p) => { p.proofBody.sourceInputs.evaluationContext.evaluatedAtUnixSeconds = "201"; }],
  ["issued-at time", (p) => { p.proofBody.issuedAtUnixSeconds = "201"; }],
  ["execution nonce identity", (p) => { p.proofBody.executionBinding.sequenceIdentifier = "mutated-sequence"; }],
  ["proof fingerprint", (p) => { p.proofFingerprint = `sha256:${"f".repeat(64)}`; }],
  ["coverage upgrade", (p) => { p.proofBody.sourceInputs.executionEvidence.calls[0].coverageStatus = "PARTIAL"; }],
  ["unknown field", (p) => { p.proofBody.sourceInputs.proposedExecution.calls[0].ignored = true; }],
  ["derived reordering", (p) => { p.proofBody.derivedArtifacts.consequenceGraph.nodes.reverse(); }]
];

test("valid baseline verifies and every critical mutation blocks", async (suite) => {
  const baseline = generateAuthorizationProof(proofInputs());
  assert.equal(verifyAuthorizationProof(JSON.parse(JSON.stringify(baseline)), { verificationTimeUnixSeconds: "200" }).status, "VALID");
  assert.equal(gateAuthorization(JSON.parse(JSON.stringify(baseline)), { verificationTimeUnixSeconds: "200" }).disposition, "BLOCK");
  for (const [name, mutate] of mutations) await suite.test(name, () => {
    const proof = JSON.parse(JSON.stringify(baseline)); mutate(proof);
    const gate = gateAuthorization(proof, { verificationTimeUnixSeconds: "200" });
    assert.notEqual(gate.verification.status, "VALID"); assert.equal(gate.disposition, "BLOCK");
  });
});

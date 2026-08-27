#!/usr/bin/env node
import { generateAuthorizationProof, generateEvaluationReceipt } from "../src/index.mjs";
import { gateAuthorization } from "../../reference-verifier/src/index.mjs";
import { createEphemeralTrustBundle, gateContext } from "../../reference-trust/examples/fixtures.mjs";
import { extraOutflowInputs, proofInputs, unknownInputs, violationInputs } from "./fixtures.mjs";

const evaluateCase = (id, inputs) => {
  const receipt = generateEvaluationReceipt(inputs);
  let proof = null; let trust = null; let gate = { disposition: "BLOCK", verification: { status: "NOT_ELIGIBLE" } };
  try { proof = generateAuthorizationProof(inputs); trust = createEphemeralTrustBundle(proof); gate = gateAuthorization(JSON.parse(JSON.stringify(proof)), gateContext(trust)); } catch (error) { if (!String(error.message).startsWith("NOT_ELIGIBLE")) throw error; }
  return { id, receipt, proof, trust, gate };
};
const cases = [evaluateCase("1", proofInputs("V2")), evaluateCase("2", violationInputs()), evaluateCase("3", extraOutflowInputs()), evaluateCase("4A", proofInputs("V2", "route-a-001")), evaluateCase("4B", proofInputs("V3", "route-b-001")), evaluateCase("5", unknownInputs())];
for (const item of cases) console.log(JSON.stringify({ Case: item.id, Containment: item.receipt.receiptBody.decision, EvaluationReceipt: "GENERATED", AuthorizationProof: item.proof ? "GENERATED" : "NOT_ELIGIBLE", Verification: item.gate.verification.status, Authorization: item.gate.authorizationAuthentication?.status ?? "NOT_APPLICABLE", Evidence: item.gate.evidenceAuthentication?.status ?? "NOT_APPLICABLE", Disposition: item.gate.disposition, ProofFingerprint: item.proof?.proofFingerprint ?? null }));
const routeA = cases.find((item) => item.id === "4A"); const routeB = cases.find((item) => item.id === "4B");
console.log(`ROUTE_DECISION_EQUIVALENT=${routeA.receipt.receiptBody.decision === routeB.receipt.receiptBody.decision}`);
console.log(`PROOF_FINGERPRINTS_EQUAL=${routeA.proof.proofFingerprint === routeB.proof.proofFingerprint}`);
const tampered = JSON.parse(JSON.stringify(cases[0].proof)); tampered.proofBody.derivedArtifacts.consequenceGraph.nodes[0].rawAmount = "9499";
const tamperedGate = gateAuthorization(tampered, gateContext(cases[0].trust));
console.log(JSON.stringify({ Case: "6", Mutation: "supplied graph node", Verification: tamperedGate.verification.status, Disposition: tamperedGate.disposition }));
const expected = ["VALID", "NOT_ELIGIBLE", "NOT_ELIGIBLE", "VALID", "VALID", "NOT_ELIGIBLE"];
console.log(`TREASURY_PROOF_DEMO=${JSON.stringify(cases.map((item) => item.gate.verification.status)) === JSON.stringify(expected) && tamperedGate.verification.status === "INVALID" ? "PASS" : "FAIL"}`);

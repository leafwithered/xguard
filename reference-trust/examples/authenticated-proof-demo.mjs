#!/usr/bin/env node
import { generateKeyPairSync } from "node:crypto";
import { generateAuthorizationProof } from "../../reference-proof/src/index.mjs";
import { proofInputs } from "../../reference-proof/examples/fixtures.mjs";
import { gateAuthorization, verifyAuthorizationProof } from "../../reference-verifier/src/index.mjs";
import { createAuthorizationAttestation, exportPublicKey } from "../src/index.mjs";
import { createEphemeralTrustBundle, gateContext } from "./fixtures.mjs";

const proof = generateAuthorizationProof(proofInputs()); const bundle = createEphemeralTrustBundle(proof); const context = gateContext(bundle);
const report = (id, gate) => console.log(JSON.stringify({ Case: id, Proof: gate.verification.status, Authorization: gate.authorizationAuthentication?.status ?? "MISSING", Evidence: gate.evidenceAuthentication?.status ?? "MISSING", Reason: gate.reasonCode, Disposition: gate.disposition }));
const caseA = gateAuthorization(proof, context); report("A", caseA);
const caseB = gateAuthorization(proof, { ...context, authorizationAttestation: undefined }); report("B", caseB);
const caseC = gateAuthorization(proof, { ...context, evidenceAttestation: undefined }); report("C", caseC);

const attackerKeys = generateKeyPairSync("ed25519");
const attackerAttestation = createAuthorizationAttestation({ proof, issuerId: "attacker.policy", keyId: "attacker-key", privateKey: attackerKeys.privateKey, issuedAtUnixSeconds: "200" });
const attackerClaimedKey = exportPublicKey(attackerKeys.publicKey);
const caseD = gateAuthorization(proof, { ...context, authorizationAttestation: attackerAttestation }); report("D", caseD);

const substitutedInputs = proofInputs(); substitutedInputs.executionEvidence.calls[0].balanceDeltas[1].rawAmount = "5";
const substitutedProof = generateAuthorizationProof(substitutedInputs);
const substitutedBundle = createEphemeralTrustBundle(substitutedProof);
const caseE = gateAuthorization(substitutedProof, { ...gateContext(substitutedBundle), evidenceAttestation: bundle.evidenceAttestation, trustedEvidenceIssuers: bundle.trustedEvidenceIssuers }); report("E", caseE);

const revoked = structuredClone(bundle.trustedAuthorizationAuthorities); revoked.authorities[0].status = "REVOKED";
const caseF = gateAuthorization(proof, { ...context, trustedAuthorizationAuthorities: revoked }); report("F", caseF);
const pass = caseA.disposition === "WOULD_EXECUTE" && [caseB, caseC, caseD, caseE, caseF].every((item) => item.disposition === "BLOCK") && verifyAuthorizationProof(proof, { verificationTimeUnixSeconds: "200" }).status === "VALID" && attackerClaimedKey.length === 59;
console.log(`TREASURY_AUTHENTICATED_PROOF_DEMO=${pass ? "PASS" : "FAIL"}`);

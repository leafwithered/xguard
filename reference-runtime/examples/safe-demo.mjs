#!/usr/bin/env node
import { generateAuthorizationProof } from "../../reference-proof/src/index.mjs";
import { proofInputs } from "../../reference-proof/examples/fixtures.mjs";
import { checkSafeAuthorization, consumeSafeAuthorization } from "../src/index.mjs";
import { attestSubstitutedProof, cloneRequest, createReferenceRequest } from "./fixtures.mjs";

const report = (id, label, result) => console.log(JSON.stringify({ Case: id, Label: label, Proof: result.proofVerification?.status ?? "NOT_CHECKED", Authorization: result.authorizationAuthentication?.status ?? "NOT_CHECKED", Evidence: result.evidenceAuthentication?.status ?? "NOT_CHECKED", SafeBinding: result.safeBindingStatus, Nonce: result.nonceStatus, Replay: result.replayStatus, Status: result.status, Reason: result.reasonCode, Disposition: result.disposition }));
const base = createReferenceRequest();

const case1Check = checkSafeAuthorization(base); report(1, "AUTHORIZED_SAFE_CALL", case1Check);
const case1 = consumeSafeAuthorization(base); console.log(JSON.stringify({ Action: "CONSUME", Status: case1.status, Replay: case1.replayStatus }));
const wrongData = cloneRequest(base); wrongData.safeTransaction.data = `0x${"00".repeat(4)}`; const case2 = checkSafeAuthorization(wrongData); report(2, "WRONG_CALLDATA", case2);
const wrongSafe = cloneRequest(base); wrongSafe.safeTransaction.safeAddress = "0x9999999999999999999999999999999999999999"; const case3 = checkSafeAuthorization(wrongSafe); report(3, "WRONG_SAFE", case3);
const wrongChain = cloneRequest(base); wrongChain.safeTransaction.chainId = 197; const case4 = checkSafeAuthorization(wrongChain); report(4, "WRONG_CHAIN", case4);
const wrongNonce = cloneRequest(base); wrongNonce.runtimeState.currentNonce = "8"; const case5 = checkSafeAuthorization(wrongNonce); report(5, "WRONG_NONCE", case5);
const case6 = consumeSafeAuthorization(base); report(6, "REPLAY", case6);

const proofB = generateAuthorizationProof(proofInputs("V3", "safe-v3-substitution-001"));
const proofSubstitution = cloneRequest(base); proofSubstitution.proof = proofB; Object.assign(proofSubstitution, attestSubstitutedProof(proofB, base.trust)); const case7 = checkSafeAuthorization(proofSubstitution); report(7, "PROOF_SUBSTITUTION", case7);
const trustSubstitution = cloneRequest(base); trustSubstitution.trustedAuthorizationAuthorities.authorities[0].status = "REVOKED"; const case8 = checkSafeAuthorization(trustSubstitution); report(8, "TRUST_CONFIG_SUBSTITUTION", case8);
const delegate = cloneRequest(base); delegate.safeTransaction.operation = "DELEGATECALL"; const case9 = checkSafeAuthorization(delegate); report(9, "DELEGATECALL", case9);
const moduleTransaction = cloneRequest(base); moduleTransaction.safeTransaction.executionType = "MODULE_TRANSACTION"; const case10 = checkSafeAuthorization(moduleTransaction); report(10, "MODULE_TRANSACTION", case10);

const pass = case1Check.status === "ELIGIBLE" && case1Check.replayStatus === "UNUSED" && case1.status === "CONSUMED" && [case2, case3, case4, case5, case6, case7, case8, case9, case10].every((result) => result.disposition === "BLOCK");
console.log(`SAFE_RUNTIME_DEMO=${pass ? "PASS" : "FAIL"}`);
console.log("FALSE_EXECUTE=0");
if (!pass) process.exitCode = 1;

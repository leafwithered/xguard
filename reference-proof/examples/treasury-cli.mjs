#!/usr/bin/env node
import { generateAuthorizationProof, generateEvaluationReceipt } from "../src/index.mjs";
import { gateAuthorization, verifyAuthorizationProof } from "../../reference-verifier/src/index.mjs";
import { proofInputs } from "./fixtures.mjs";

const action = process.argv[2]; const inputs = proofInputs();
if (action === "evaluate") console.log(JSON.stringify(generateEvaluationReceipt(inputs)));
else {
  const proof = generateAuthorizationProof(inputs);
  if (action === "prove") console.log(JSON.stringify(proof));
  else if (action === "verify") console.log(JSON.stringify(verifyAuthorizationProof(JSON.parse(JSON.stringify(proof)), { verificationTimeUnixSeconds: "200" })));
  else if (action === "gate") console.log(JSON.stringify(gateAuthorization(JSON.parse(JSON.stringify(proof)), { verificationTimeUnixSeconds: "200" })));
  else throw new TypeError("usage: treasury-cli.mjs evaluate|prove|verify|gate");
}

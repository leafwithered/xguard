import {
  FixtureTransport,
  XGuardReferenceClient,
  isValidVerification,
  shouldExecute
} from "../src";
import { syntheticAuthorizeRequest, syntheticVerifyRequest } from "../synthetic-requests";

async function main(): Promise<void> {
  const client = new XGuardReferenceClient({
    transport: new FixtureTransport({
      repositoryRoot: process.cwd(),
      authorizeOutcome: "PASS",
      verifyOutcome: "VALID"
    })
  });

  const authorization = await client.authorize(syntheticAuthorizeRequest());
  const verification = shouldExecute(authorization) ? await client.verify(syntheticVerifyRequest()) : null;
  const applicationDecision = verification && isValidVerification(verification) ? "WOULD_EXECUTE" : "BLOCK";

  console.log(`Authorization decision: ${authorization.decision}`);
  console.log(`Verification status: ${verification?.status ?? "NOT_ATTEMPTED"}`);
  console.log(`Application decision: ${applicationDecision}`);
  console.log("REFERENCE ONLY — NO TRANSACTION WAS SIGNED OR SENT");
}

void main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});

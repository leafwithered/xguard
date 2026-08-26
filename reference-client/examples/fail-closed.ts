import {
  FixtureTransport,
  XGuardReferenceClient,
  isValidVerification,
  shouldExecute
} from "../src";
import { syntheticAuthorizeRequest, syntheticVerifyRequest } from "../synthetic-requests";

const repositoryRoot = process.cwd();

async function authorizationDisposition(outcome: "VIOLATION" | "UNDETERMINED"): Promise<"BLOCK"> {
  const client = new XGuardReferenceClient({ transport: new FixtureTransport({ repositoryRoot, authorizeOutcome: outcome }) });
  if (shouldExecute(await client.authorize(syntheticAuthorizeRequest()))) throw new Error(`${outcome} was incorrectly treated as executable`);
  return "BLOCK";
}

async function verificationDisposition(outcome: "INVALID" | "UNSUPPORTED" | "UNDETERMINED_CONTAINMENT"): Promise<"BLOCK"> {
  const client = new XGuardReferenceClient({ transport: new FixtureTransport({ repositoryRoot, verifyOutcome: outcome }) });
  if (isValidVerification(await client.verify(syntheticVerifyRequest()))) throw new Error(`${outcome} was incorrectly treated as valid`);
  return "BLOCK";
}

async function main(): Promise<void> {
  console.log(`VIOLATION -> ${await authorizationDisposition("VIOLATION")}`);
  console.log(`UNDETERMINED -> ${await authorizationDisposition("UNDETERMINED")}`);
  console.log(`INVALID -> ${await verificationDisposition("INVALID")}`);
  console.log(`UNSUPPORTED -> ${await verificationDisposition("UNSUPPORTED")}`);
  console.log(`UNDETERMINED_CONTAINMENT -> ${await verificationDisposition("UNDETERMINED_CONTAINMENT")}`);
  console.log("XGUARD_REFERENCE_CLIENT_FAIL_CLOSED=PASS");
}

void main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});

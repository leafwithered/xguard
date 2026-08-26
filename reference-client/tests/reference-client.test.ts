import assert from "node:assert/strict";
import test from "node:test";
import {
  FixtureTransport,
  MalformedReferenceResponseError,
  ReferenceTransportError,
  UnsupportedReferenceVersionError,
  XGuardReferenceClient,
  isValidVerification,
  shouldExecute,
  type AuthorizeRequest,
  type JsonObject,
  type XGuardTransport
} from "../src";
import { syntheticAuthorizeRequest, syntheticVerifyRequest } from "../synthetic-requests";

const repositoryRoot = process.cwd();
const client = (authorizeOutcome: "PASS" | "VIOLATION" | "UNDETERMINED" = "PASS", verifyOutcome: "VALID" | "INVALID" | "UNSUPPORTED" | "UNDETERMINED_CONTAINMENT" = "VALID") =>
  new XGuardReferenceClient({ transport: new FixtureTransport({ repositoryRoot, authorizeOutcome, verifyOutcome }) });

test("authorization outcomes remain distinct and fail closed", async () => {
  assert.equal((await client("PASS").authorize(syntheticAuthorizeRequest())).decision, "PASS");
  assert.equal((await client("VIOLATION").authorize(syntheticAuthorizeRequest())).decision, "VIOLATION");
  assert.equal((await client("UNDETERMINED").authorize(syntheticAuthorizeRequest())).decision, "UNDETERMINED");
  assert.equal(shouldExecute({ decision: "PASS" }), true);
  assert.equal(shouldExecute({ decision: "VIOLATION" }), false);
  assert.equal(shouldExecute({ decision: "UNDETERMINED" }), false);
});

test("verification outcomes remain distinct and fail closed", async () => {
  const valid = await client("PASS", "VALID").verify(syntheticVerifyRequest());
  const invalid = await client("PASS", "INVALID").verify(syntheticVerifyRequest());
  const unsupported = await client("PASS", "UNSUPPORTED").verify(syntheticVerifyRequest());
  const undetermined = await client("PASS", "UNDETERMINED_CONTAINMENT").verify(syntheticVerifyRequest());
  assert.equal(isValidVerification(valid), true);
  assert.equal(isValidVerification(invalid), false);
  assert.equal(isValidVerification(unsupported), false);
  assert.deepEqual({ status: undetermined.status, containment: undetermined.containment }, { status: "INVALID", containment: "UNDETERMINED" });
});

test("unknown interface version is rejected before transport", async () => {
  const request = { ...syntheticAuthorizeRequest(), interfaceVersion: "xguard-api-sdk-spec-v9" } as unknown as AuthorizeRequest;
  await assert.rejects(client().authorize(request), UnsupportedReferenceVersionError);
});

test("unknown response decisions are rejected", async () => {
  const fixture = JSON.parse(await (await import("node:fs/promises")).readFile("examples/authorize-pass.json", "utf8")) as JsonObject;
  const transport: XGuardTransport = {
    async authorize() { return { ...fixture, decision: "ALLOW" }; },
    async verify() { return {}; }
  };
  await assert.rejects(new XGuardReferenceClient({ transport }).authorize(syntheticAuthorizeRequest()), MalformedReferenceResponseError);
});

test("transport failures remain transport errors", async () => {
  const transport: XGuardTransport = {
    async authorize() { throw new Error("fixture unavailable"); },
    async verify() { throw new Error("fixture unavailable"); }
  };
  await assert.rejects(new XGuardReferenceClient({ transport }).authorize(syntheticAuthorizeRequest()), ReferenceTransportError);
});

test("fixture transport performs no network request", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => { throw new Error("network access attempted"); }) as typeof fetch;
  try {
    assert.equal((await client().authorize(syntheticAuthorizeRequest())).decision, "PASS");
    assert.equal((await client().verify(syntheticVerifyRequest())).status, "VALID");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

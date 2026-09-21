import test from "node:test";
import assert from "node:assert/strict";
import { JsonRpcEvmEvidenceProvider, encodeV3ExactInputSingle } from "../src/provider.mjs";
import { resolveTool } from "../../scripts/foundry-tools.mjs";

for (const url of ["https://example.invalid", "http://example.invalid", "http://user:password@127.0.0.1", "file:///tmp/node", "http://127.0.0.2"]) test(`reject non-loopback/credentialed RPC: ${url}`, () => {
  assert.throws(() => new JsonRpcEvmEvidenceProvider({ rpcUrl: url }));
});
test("offline tool discovery gives actionable failure without downloads", () => {
  assert.throws(() => resolveTool("solc", { EFFECTBIND_SOLC_BIN: "missing-test-solc.exe" }), /No downloads are attempted/);
});
test("encoder rejects malformed fields before any network operation", () => {
  assert.throws(() => encodeV3ExactInputSingle({ tokenIn: "invalid" }));
});

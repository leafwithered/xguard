import test from "node:test";
import assert from "node:assert/strict";
import { startAnvil, JsonRpcEvmEvidenceProvider } from "../src/provider.mjs";

const enabled = process.env.EFFECTBIND_ENABLE_FORK === "1";
test("optional pinned fork context smoke (not protocol verification)", { skip: !enabled ? "explicit fork opt-in absent; fork/live verification not performed" : false }, async t => {
  const url = process.env.EFFECTBIND_RPC_URL;
  const block = process.env.EFFECTBIND_FORK_BLOCK;
  const hash = process.env.EFFECTBIND_FORK_BLOCK_HASH;
  const chainId = Number(process.env.EFFECTBIND_FORK_CHAIN_ID);
  assert.ok(url && block && /^0x[0-9a-f]{64}$/u.test(hash ?? "") && Number.isSafeInteger(chainId) && chainId > 0, "fork requires URL, block, externally established block hash and chain ID");
  const anvil = await startAnvil({ chainId, fork: { url, block } });
  t.after(() => anvil.stop()); await anvil.ready;
  const provider = new JsonRpcEvmEvidenceProvider({ rpcUrl: anvil.url });
  const pinned = await provider.block(`0x${BigInt(block).toString(16)}`);
  assert.equal(pinned.hash, hash);
  assert.equal(pinned.number, block);
  // No account impersonation, swap, or official router claim is made here.
});

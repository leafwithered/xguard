import { spawnSync } from "node:child_process";
import { resolveTool } from "./foundry-tools.mjs";

try {
  const args = process.argv.slice(2);
  if (!args.length || args.some(arg => arg === "--use" || arg.startsWith("--use="))) {
    throw new Error("Provide a Forge command; compiler selection uses EFFECTBIND_SOLC_BIN, not --use.");
  }
  const result = spawnSync(resolveTool("forge"), [...args, "--use", resolveTool("solc"), "--offline"], {
    stdio: "inherit", windowsHide: true
  });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}

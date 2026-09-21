import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import path from "node:path";

export function resolveTool(name, env = process.env) {
  const key = `EFFECTBIND_${name.toUpperCase()}_BIN`;
  const names = name === "solc" ? ["solc-0.8.24", "solc"] : [name];
  const dirs = [path.join(homedir(), ".foundry", "bin"), ...(env.PATH ?? env.Path ?? "").split(path.delimiter)];
  const candidates = env[key] ? [path.resolve(env[key])] : dirs.flatMap(dir => names.flatMap(n =>
    process.platform === "win32" ? [path.join(dir, `${n}.exe`)] : [path.join(dir, n)]));
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8", timeout: 5000, windowsHide: true });
    if (probe.status !== 0) continue;
    if (name === "solc" && !/Version:\s*0\.8\.24(?:\+|\s|$)/u.test(probe.stdout)) continue;
    return path.resolve(candidate);
  }
  throw new Error(`Required local ${name}${name === "solc" ? " 0.8.24" : ""} unavailable. Set ${key} to its executable. No downloads are attempted.`);
}

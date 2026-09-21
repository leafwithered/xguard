import {spawnSync} from "node:child_process";
// Explicit invocation opts in to isolated local PostgreSQL and fork execution.
// Upstream RPC still requires an explicit endpoint or public read-only opt-in.
const result=spawnSync(process.execPath,["--test",new URL("./acceptance.test.mjs",import.meta.url).pathname.replace(/^\/(\w:)/,"$1")],{stdio:"inherit",env:{...process.env,EFFECTBIND_SERVICE_ACCEPTANCE:"1"},windowsHide:true});
process.exitCode=result.status??1;

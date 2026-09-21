import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {createServer} from "node:net";
const exec=promisify(execFile);
// A new disposable local cluster only. Never controls the machine's existing main cluster.
export async function postgresFixture() {
  const probe=createServer();await new Promise(r=>probe.listen(0,"127.0.0.1",r));const port=probe.address().port;await new Promise(r=>probe.close(r));
  const run=async(...args)=>(await exec("wsl.exe",["-d","Ubuntu-24.04","--",...args],{windowsHide:true,timeout:45000,maxBuffer:1024*1024})).stdout.trim();
  const directory=await run("mktemp","-d","/tmp/effectbind-postgres.XXXXXX");
  if(!/^\/tmp\/effectbind-postgres\.[A-Za-z0-9]+$/.test(directory))throw new Error("INVALID_TEMP_CLUSTER");
  const bin="/usr/lib/postgresql/16/bin/";
  await run(`${bin}initdb`,"-D",`${directory}/data`,"-A","trust","-U","effectbind_owner","--no-locale","-E","UTF8");
  const start=()=>run(`${bin}pg_ctl`,"-D",`${directory}/data`,"-l",`${directory}/server.log`,"-o",`-h 127.0.0.1 -p ${port} -k ${directory}`,"-w","start");
  const stop=()=>run(`${bin}pg_ctl`,"-D",`${directory}/data`,"-m","fast","-w","stop");
  await start();
  return {directory,port,url:`postgresql://effectbind_owner@127.0.0.1:${port}/postgres`,start,stop,version:await run(`${bin}postgres`,"--version")};
}

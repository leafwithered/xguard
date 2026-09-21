import {mkdtemp,readFile,readdir,rm,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {resolveTool} from "../../scripts/foundry-tools.mjs";
const root=path.resolve(new URL("../..",import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,"$1")),project=path.join(root,"official-safe"),dirs=[];
async function build(){const dir=await mkdtemp(path.join(tmpdir(),"effectbind-build-"));dirs.push(dir);const out=path.join(dir,"out"),cache=path.join(dir,"cache");const r=spawnSync(resolveTool("forge"),["build","--root",project,"--out",out,"--cache-path",cache,"--use",resolveTool("solc"),"--offline"],{encoding:"utf8",windowsHide:true});if(r.status!==0)throw new Error(r.stderr||r.stdout);const artifact=JSON.parse(await readFile(path.join(out,"EffectBindGuard.sol","EffectBindGuard.json"),"utf8"));return {creation:createHash("sha256").update(artifact.bytecode.object).digest("hex"),runtime:createHash("sha256").update(artifact.deployedBytecode.object).digest("hex")};}
try{const first=await build(),second=await build(),match=first.creation===second.creation&&first.runtime===second.runtime;const value={format:"effectbind-build-reproducibility-v1",toolchain:{forge:"1.7.1",solc:"0.8.24",optimizer:true,optimizerRuns:200,viaIR:true,evmVersion:"paris"},first,second,match};await writeFile(path.join(root,"audit/artifacts/build-reproducibility.json"),JSON.stringify(value,null,2)+"\n");console.log(JSON.stringify(value,null,2));if(!match)process.exitCode=1;}finally{for(const dir of dirs)await rm(dir,{recursive:true,force:true});}

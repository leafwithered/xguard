import {readFile,writeFile,readdir,stat} from "node:fs/promises";
import {createHash} from "node:crypto";
import {execFileSync} from "node:child_process";
import path from "node:path";
const root=path.resolve(new URL("../..",import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,"$1"));
const json=async p=>JSON.parse(await readFile(path.join(root,p),"utf8"));
const lock=await json("package-lock.json"),components=[];
for(const [name,pkg] of Object.entries(lock.packages??{})){if(!name||!pkg.version)continue;components.push({type:"library",name:name.replace(/^node_modules\//,""),version:pkg.version,licenses:pkg.license?[{license:{id:pkg.license}}]:undefined,hashes:pkg.integrity?[{alg:"SHA-512",content:pkg.integrity.replace(/^sha512-/,"")}]:undefined});}
components.sort((a,b)=>a.name.localeCompare(b.name));
const sbom={bomFormat:"CycloneDX",specVersion:"1.5",serialNumber:"urn:uuid:00000000-0000-4000-8000-000000000001",version:1,metadata:{component:{type:"application",name:"xguard-effectbind",version:"0.1.0"}},components};
await writeFile(path.join(root,"audit/artifacts/sbom.cdx.json"),JSON.stringify(sbom,null,2)+"\n");
const tracked=execFileSync("git",["ls-files","--cached","--others","--exclude-standard"],{cwd:root,encoding:"utf8"}).trim().split(/\r?\n/).filter(Boolean);
const selected=tracked.filter(p=>/^(authorization-service\/|official-safe\/(src|test)\/|official-safe\/vendor\/(LICENSE|provenance.json)|reference-(kernel|adapters|proof|trust|runtime|verifier|evidence)\/src\/|schemas\/|docs\/audit\/|audit\/(artifacts|scripts|tests)\/|package(-lock)?\.json$)/.test(p)&&p!=="audit/MANIFEST.json");
const artifacts=[];for(const file of selected){const data=await readFile(path.join(root,file));artifacts.push({path:file.replaceAll("\\","/"),sha256:createHash("sha256").update(data).digest("hex"),bytes:data.length});}
const git=(...args)=>execFileSync("git",args,{cwd:root,encoding:"utf8"}).trim();
const artifactSetHash=createHash("sha256").update(artifacts.map(x=>`${x.path}\0${x.sha256}\n`).join("")).digest("hex");
const manifest={format:"effectbind-audit-manifest-v1",baselineCommit:"333880294ce3317198f6bec8db455729dd96483b",candidateSelector:"commit containing this manifest with subject: security: harden effectbind for external audit",selfReferencePolicy:"MANIFEST.json is intentionally excluded from its own artifact set",artifactSetHash,artifacts};
await writeFile(path.join(root,"audit/MANIFEST.json"),JSON.stringify(manifest,null,2)+"\n");
console.log(`SBOM_COMPONENTS=${components.length} MANIFEST_FILES=${artifacts.length} ARTIFACT_SET_SHA256=${manifest.artifactSetHash}`);

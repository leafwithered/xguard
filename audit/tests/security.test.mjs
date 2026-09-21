import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {connect} from "node:net";
import {spawnSync} from "node:child_process";
import {generateKeyPairSync,randomUUID} from "node:crypto";
import {mkdtemp,writeFile,chmod,symlink,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {canonicalJSONString,fingerprint} from "../../reference-kernel/src/canonicalize.mjs";
import {JsonRpcEvmEvidenceProvider} from "../../reference-evidence/src/provider.mjs";
import {LocalFileSigner} from "../../authorization-service/src/signer.mjs";
import {listen} from "../../authorization-service/src/http.mjs";
import {digest,validateRequest} from "../../authorization-service/src/model.mjs";

const address=`0x${"11".repeat(20)}`,hash=`0x${"22".repeat(32)}`,fp=`sha256:${"33".repeat(32)}`;
function request(){return {version:1,requestId:randomUUID(),scope:"audit",tx:{safe:address,chainId:1,nonce:"3",to:address,data:"0x12345678",value:"0",operation:0,safeTxGas:"0",baseGas:"0",gasPrice:"0",gasToken:address,refundReceiver:address},signatures:`0x${"44".repeat(130)}`,proof:{type:"effectbind-official-safe-prediction-v1",issuerId:"test",prediction:{safeTxHash:hash,identityFingerprint:fp,effects:{}},manifest:{},registry:{},proof:{},signature:"A".repeat(86)},validUntil:"1700000000"};}

test("canonicalization distinguishes security values and ignores object key order",()=>{
 const a={z:1,a:{y:"e\u0301",x:[1,"1",null]}},b={a:{x:[1,"1",null],y:"e\u0301"},z:1};
 assert.equal(canonicalJSONString(a),canonicalJSONString(b));assert.equal(fingerprint(a),fingerprint(b));
 for(const mutant of [{...a,z:"1"},{...a,z:0},{...a,extra:null},{...a,a:{...a.a,y:"é"}},{...a,a:{...a.a,x:["1",1,null]}}])assert.notEqual(fingerprint(a),fingerprint(mutant));
});

test("request boundary rejects address numeric Unicode depth and secret mutations",()=>{
 const changes=[r=>r.tx.safe=r.tx.safe.toUpperCase(),r=>r.tx.safe="0x0",r=>r.tx.nonce="00",r=>r.tx.nonce=(2n**256n).toString(),r=>r.tx.value="-1",r=>r.tx.data="0X12345678",r=>r.validUntil="9999999999999",r=>r.proof.issuerId="é",r=>r.proof.manifest={password:"x"},r=>{let x=r.proof.manifest;for(let i=0;i<50;i++)x=x.x={};}];
 for(const change of changes){const r=request();change(r);assert.throws(()=>validateRequest(r,"audit"));}
});

test("LocalFileSigner rejects missing corrupt empty wrong-key symlink and replacement",async t=>{
 const dir=await mkdtemp(path.join(tmpdir(),"effectbind-signer-audit-"));t.after(()=>rm(dir,{recursive:true,force:true}));const file=path.join(dir,"keys.json"),link=path.join(dir,"link.json");
 const ed=generateKeyPairSync("ed25519"),rsa=generateKeyPairSync("rsa",{modulusLength:2048});
 for(const value of ["", "{", "[]", JSON.stringify({k:rsa.privateKey.export({type:"pkcs8",format:"pem"})}), JSON.stringify({bad_key:"no-key"})]){await writeFile(file,value,{mode:0o600});await assert.rejects(new LocalFileSigner(file).load("k"),e=>e.code==="SIGNER_UNAVAILABLE");}
 await writeFile(file,JSON.stringify({k:ed.privateKey.export({type:"pkcs8",format:"pem"})}),{mode:0o600});assert.equal((await new LocalFileSigner(file).load("k")).asymmetricKeyType,"ed25519");
 await assert.rejects(new LocalFileSigner(file).load("missing"),e=>e.code==="SIGNER_UNAVAILABLE");
 try{await symlink(file,link,"file");await assert.rejects(new LocalFileSigner(link).load("k"),e=>e.code==="SIGNER_UNAVAILABLE");}catch(error){if(error.code!=="EPERM")throw error;}
 if(process.platform!=="win32"){await chmod(file,0o644);await assert.rejects(new LocalFileSigner(file).load("k"),e=>e.code==="SIGNER_UNAVAILABLE");}
});

async function rpcCase(responder,action=p=>p.rpc("eth_chainId")){
 const server=createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);const q=JSON.parse(Buffer.concat(chunks));const out=await responder(q,res);if(out!==undefined&&!res.writableEnded){res.setHeader("content-type","application/json");res.end(typeof out==="string"?out:JSON.stringify(out));}});await new Promise(r=>server.listen(0,"127.0.0.1",r));try{return await action(new JsonRpcEvmEvidenceProvider({rpcUrl:`http://127.0.0.1:${server.address().port}`}));}finally{await new Promise(r=>server.close(r));}}
test("RPC rejects malformed JSON envelopes wrong ids HTTP errors and invalid blocks",async()=>{
 const cases=[async(q)=>"{",async(q)=>({jsonrpc:"2.0",id:q.id+1,result:"0x1"}),async(q)=>({jsonrpc:"1.0",id:q.id,result:"0x1"}),async(q)=>({jsonrpc:"2.0",id:q.id,result:"0x1",error:{code:-1,message:"x"}}),async(q)=>({jsonrpc:"2.0",id:q.id,error:{code:"bad",message:1}})];
 for(const responder of cases)await assert.rejects(rpcCase(responder));
 await assert.rejects(rpcCase((q,res)=>{res.statusCode=503;res.end("down");}));
 await assert.rejects(rpcCase(q=>({jsonrpc:"2.0",id:q.id,result:{number:"1",hash:"0x1",parentHash:"0x2",timestamp:"x"}}),p=>p.block()));
 assert.equal(await rpcCase(q=>({jsonrpc:"2.0",id:q.id,result:"0x1"})),"0x1");
});

test("HTTP rejects malformed methods content types bodies UTF-8 auth and deep input without leaks",async t=>{
 const token="audit-token",logs=[];const service={config:{callers:[{id:"audit",tokenHash:digest(token),scopes:["audit"]}]},ready:async()=>true,issue:async()=>({state:"ISSUED"}),get:async()=>({state:"ISSUED"}),revoke:async()=>({state:"REVOKED"})};
 const server=await listen(service,{log:x=>logs.push(x)});t.after(()=>server.close());const call=(route,options={})=>fetch(server.url+route,{signal:AbortSignal.timeout(3000),...options});
 assert.equal((await call("/v1/authorizations",{method:"PUT",headers:{authorization:`Bearer ${token}`}})).status,404);
 assert.equal((await call("/v1/authorizations",{method:"POST",headers:{authorization:`Bearer ${token}`},body:"{}"})).status,415);
 assert.equal((await call("/v1/authorizations",{method:"POST",headers:{authorization:"Bearer wrong","content-type":"application/json"},body:"{}"})).status,401);
 assert.equal((await call("/v1/authorizations",{method:"POST",headers:{authorization:`Bearer ${token}`,"content-type":"application/json"},body:""})).status,400);
 const raw=await new Promise((resolve,reject)=>{
  const url=new URL(server.url);const s=connect(Number(url.port),"127.0.0.1",()=>{
   const head=Buffer.from(`POST /v1/authorizations HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n`);
   s.write(Buffer.concat([head,Buffer.from([0xc3,0x28])]));
  });
  let data="";s.on("data",c=>data+=c);s.on("end",()=>resolve(data));s.on("error",reject);
 });assert.match(raw,/400 Bad Request/);
 assert.ok(!JSON.stringify(logs).includes(token));
});

test("service startup requires explicit controlled-local runtime acknowledgement",()=>{
 const env={...process.env};delete env.EFFECTBIND_RUNTIME_MODE;const result=spawnSync(process.execPath,["authorization-service/src/main.mjs"],{cwd:path.resolve(new URL("../..",import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,"$1")),env,encoding:"utf8",windowsHide:true});
 assert.notEqual(result.status,0);assert.match(result.stderr,/EXPLICIT_LOCAL_CONTROLLED_TEST_MODE_REQUIRED/);
});

test("exhaustive short credential lifecycle model never reopens a terminal state",()=>{
 const actions=["register","revoke","expire","consume","finalize-success","finalize-failure","duplicate-event"];
 const next=(state,action)=>({ISSUED:{register:"REGISTERED",revoke:"REVOKED",expire:"EXPIRED"},REGISTERED:{revoke:"REVOKED",expire:"EXPIRED",consume:"CONSUMED"},CONSUMED:{"finalize-success":"FINALIZED_SUCCESS","finalize-failure":"FINALIZED_FAILURE"}}[state]?.[action]??state);
 const terminal=new Set(["REVOKED","EXPIRED","FINALIZED_SUCCESS","FINALIZED_FAILURE"]);let explored=0;
 function walk(state,depth){if(depth===5)return;for(const action of actions){const after=next(state,action);if(terminal.has(state))assert.equal(after,state);explored++;walk(after,depth+1);}}
 walk("ISSUED",0);assert.equal(explored,19607);
});

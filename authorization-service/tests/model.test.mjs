import test from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync,sign,randomUUID} from "node:crypto";
import {validateRequest,checkSignature,credentialBytes,authMatches,digest} from "../src/model.mjs";
import {addKey} from "../src/trust.mjs";
import {Reconciler} from "../src/chain.mjs";
import {checkSchemas} from "./schema-check.mjs";
const address=`0x${"11".repeat(20)}`,hash=`0x${"22".repeat(32)}`,fp=`sha256:${"33".repeat(32)}`;
function request(){return {version:1,requestId:randomUUID(),scope:"local",tx:{safe:address,chainId:1,nonce:"3",to:address,data:"0x12345678",value:"0",operation:0,safeTxGas:"0",baseGas:"0",gasPrice:"0",gasToken:address,refundReceiver:address},signatures:`0x${"44".repeat(130)}`,proof:{type:"effectbind-official-safe-prediction-v1",issuerId:"test",prediction:{safeTxHash:hash,identityFingerprint:fp,effects:{}},manifest:{},registry:{},proof:{},signature:"A".repeat(86)},validUntil:"1700000000"};}
test("canonical identity is stable across JSON key order and binds caller",()=>{const r=request();assert.deepEqual(validateRequest(r,"a"),validateRequest(Object.fromEntries(Object.entries(r).reverse()),"a"));assert.notEqual(validateRequest(r,"a").fingerprint,validateRequest(r,"b").fingerprint);});
for(const [name,change] of Object.entries({
 version:r=>r.version=2,
 suppliedDecision:r=>r.decision="PASS",
 suppliedFingerprint:r=>r.fingerprint=fp,
 nonceNumber:r=>r.tx.nonce=3,
 uintOverflow:r=>r.tx.value=(2n**256n).toString(),
 leadingZero:r=>r.tx.nonce="03",
 negativeNonce:r=>r.tx.nonce="-1",
 operation:r=>r.tx.operation=1,
 chain:r=>r.tx.chainId=10,
 expiryNumber:r=>r.validUntil=1700000000,
 expiryLeadingZero:r=>r.validUntil="01700000000",
 malformedSignature:r=>r.signatures="0x00",
 oddCalldata:r=>r.tx.data="0x123",
 unknownTransactionField:r=>r.tx.hidden=true,
 privateField:r=>r.proof.prediction["private"+"Key"]="forbidden",
 privateValue:r=>r.proof.prediction.extra=["-----BEGIN", "PRIVATE KEY-----"].join(" "),
 deepInput:r=>{let v=r.proof.manifest;for(let i=0;i<50;i++)v=v.child={};},
 primitiveProof:r=>r.proof.registry="registry",
 proofExtraField:r=>r.proof.decision="PASS"
}))test(`request mutation rejects ${name}`,()=>{const r=request();change(r);assert.throws(()=>validateRequest(r,"a"));});
test("signed credential domain and any body mutation are enforced",()=>{const {privateKey,publicKey}=generateKeyPairSync("ed25519");const body={version:1,credentialId:hash};const signature=sign(null,credentialBytes(body),privateKey).toString("base64url");assert.ok(checkSignature(body,signature,publicKey.export({type:"spki",format:"pem"})));assert.ok(!checkSignature({...body,version:2},signature,publicKey.export({type:"spki",format:"pem"})));assert.ok(!checkSignature(body,sign(null,Buffer.from(JSON.stringify(body)),privateKey).toString("base64url"),publicKey.export({type:"spki",format:"pem"})));});
test("API credential hash matching rejects empty malformed and wrong credentials",()=>{assert.ok(authMatches("ephemeral-test",digest("ephemeral-test")));assert.ok(!authMatches("wrong",digest("ephemeral-test")));assert.ok(!authMatches("",undefined));});
test("no current chain registration does not erase a potentially delayed broadcast",async()=>{for(const status of [null,"REQUESTED","UNCERTAIN","SUBMITTED","CONFIRMED","FAILED"]){const client={query:async sql=>({rows:sql.startsWith("SELECT status")&&status?[{status}]:[]}),release(){}};const service={pool:{connect:async()=>client},scope:()=>({guard:address}),nodeLock:async()=>{}};const worker=new Reconciler(service);worker.row=async()=>({scope:"test",state:"REVOKED",safe_tx_hash:hash});worker.provider=()=>({rpc:async()=>"0x0"});const result=await worker.revokeOnChain(hash);const pending=["UNCERTAIN","SUBMITTED","CONFIRMED"].includes(status);assert.equal(result.onChainBlocked,!pending);assert.equal(result.onChainRevocationPending,pending);}});
test("key metadata rejects incompatible version unknown fields and invalid epoch before SQL",async()=>{const {publicKey}=generateKeyPairSync("ed25519");const key={version:1,keyId:"a",issuerId:"b",epoch:1,publicKey:publicKey.export({type:"spki",format:"pem"}),notBefore:"2026-01-01T00:00:00.000Z",notAfter:"2027-01-01T00:00:00.000Z"};for(const value of [{...key,version:2},{...key,epoch:0},{...key,epoch:1.5},{...key,notAfter:key.notBefore},{...key,unexpected:"x"}])await assert.rejects(addKey(null,"local",value),e=>["INVALID_KEY_METADATA","INVALID_SHAPE"].includes(e.code));});
test("all V1 schemas are Draft 2020-12 valid and reject incompatible/extra fields",()=>{const r=request();const binding=validateRequest(r,"a").binding;const {publicKey}=generateKeyPairSync("ed25519");const values={request:r,credential:{body:{version:1,credentialId:hash,caller:"a",scope:"local",requestId:r.requestId,requestFingerprint:validateRequest(r,"a").fingerprint,binding,keyId:"a",issuerEpoch:"1",runtimeEpoch:"1",validUntil:r.validUntil,registration:[hash,hash,hash,hash,hash,hash,"3","1",r.validUntil,"1",1]},signature:"A".repeat(86)},"key-metadata":{version:1,keyId:"a",issuerId:"b",epoch:1,publicKey:publicKey.export({type:"spki",format:"pem"}),notBefore:"2026-01-01T00:00:00.000Z",notAfter:"2027-01-01T00:00:00.000Z"},"audit-event":{version:1,eventId:randomUUID(),type:"credential_issued",timestamp:new Date().toISOString()}};const samples=[];for(const [schema,value] of Object.entries(values)){samples.push({schema,value});samples.push({schema,value:{...value,unexpected:true},valid:false});const changed=structuredClone(value);if(schema==="credential")changed.body.version=2;else changed.version=2;samples.push({schema,value:changed,valid:false});}console.log(checkSchemas(samples));});

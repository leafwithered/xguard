import {randomUUID} from "node:crypto";
import {performance} from "node:perf_hooks";
import {fingerprint} from "../../reference-kernel/src/canonicalize.mjs";
import {registration,verify as verifyProof} from "../../official-safe/js/authorization.mjs";
import {JsonRpcEvmEvidenceProvider} from "../../reference-evidence/src/provider.mjs";
import {abi,call,nonce} from "../../official-safe/js/rpc.mjs";
import {audit,schemaCurrent,transaction,transition} from "./database.mjs";
import {trust} from "./trust.mjs";
import {checkSignature,equal,fail,ServiceError,validateRequest} from "./model.mjs";

export class AuthorizationService {
 constructor({pool,signer,config,fault=null}){this.pool=pool;this.signer=signer;this.config=config;this.fault=fault;}
 hit(point){if(this.fault===`crash_${point}`)process.exit(86);if(this.fault===point)throw new ServiceError("INJECTED_FAILURE",503);}
 async nodeLock(c,scope){const origin=new URL(this.scope(scope).rpcUrl).origin;await c.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",[`snapshot-node:${origin}`]);}
 scope(scope){const s=this.config.scopes[scope];if(!s)fail("SCOPE_FORBIDDEN",403);return s;}
 options(request,t){const s=this.scope(request.scope);if(request.tx.safe!==s.trustedSafeIdentity.safe||request.tx.safe!==t.epoch.safe||s.guard!==t.epoch.guard)fail("SAFE_SCOPE",403);
 return {...s,provider:new JsonRpcEvmEvidenceProvider({rpcUrl:s.rpcUrl}),tx:request.tx,signatures:request.signatures,trustedIssuers:t.trustedIssuers};}
 async ready(){try{await schemaCurrent(this.pool);for(const [scope,s] of Object.entries(this.config.scopes)){const t=await trust(this.pool,scope);const signer=await this.signer.getPublicMetadata(t.active.key_id);if(signer.publicKey!==t.active.public_key)throw new Error();const p=new JsonRpcEvmEvidenceProvider({rpcUrl:s.rpcUrl});if(BigInt(await call(p,s.guard,abi("issuerEpoch()"))).toString()!==t.epoch.epoch||`0x${(await call(p,s.guard,abi("authorizer()"))).slice(-40)}`!==t.epoch.authorizer)throw new Error();}return true;}catch{return false;}}
 async validRow(c,row,request,{chain=true}={}){
 const t=await trust(c,row.scope);const key=t.keys.find(k=>k.key_id===row.key_id);
 const proofKey=t.keys.find(k=>k.key_id===request.proof.issuerId);
 if(!key?.timely||!proofKey?.timely||!["ACTIVE","RETIRING"].includes(key.status)||!["ACTIVE","RETIRING"].includes(proofKey.status)||row.runtime_epoch!==t.epoch.epoch)fail("TRUST_REVOKED");
 if(Date.parse(row.expires_at)<=Date.now())fail("EXPIRED");
 if(!checkSignature(row.body,row.signature,key.public_key))fail("CREDENTIAL_SIGNATURE");
 const {binding}=validateRequest(request,row.body.caller);
 if(!equal(binding,row.body.binding)||row.body.keyId!==row.key_id||row.body.issuerEpoch!==key.epoch||row.body.credentialId!==row.credential_id||row.body.runtimeEpoch!==row.runtime_epoch||row.body.requestFingerprint!==fingerprint({binding,signatures:request.signatures})||row.safe_tx_hash!==binding.safeTxHash||row.safe_nonce!==binding.nonce)fail("CREDENTIAL_BINDING");
 const p=this.options(request,t).provider;
 if(chain){const block=await p.block();if(BigInt(block.timestamp)>BigInt(row.body.validUntil))fail("EXPIRED");if(BigInt(await call(p,t.epoch.guard,abi("issuerEpoch()"))).toString()!==row.runtime_epoch||`0x${(await call(p,t.epoch.guard,abi("authorizer()"))).slice(-40)}`!==t.epoch.authorizer)fail("CHAIN_TRUST_MISMATCH");}
 return {t,p};
 }
 async issue(caller,idempotencyKey,request){
 if(!/^[-A-Za-z0-9_.:]{1,128}$/.test(idempotencyKey??""))fail("INVALID_IDEMPOTENCY_KEY",400);
 let canonical;try{canonical=validateRequest(request,caller);this.scope(request.scope);}catch(error){await transaction(this.pool,"invalid-request",c=>audit(c,"request_rejected",{caller,reason:"INVALID_REQUEST"}));throw error;}
 const started=performance.now();
 try{const result=await transaction(this.pool,request.scope,async c=>{
 this.hit("after_replay_lock");await schemaCurrent(c);await this.nodeLock(c,request.scope);
 const existing=(await c.query("SELECT * FROM effectbind.authorization_requests WHERE caller=$1 AND idempotency_key=$2",[caller,idempotencyKey])).rows[0];
 if(existing){if(existing.fingerprint!==canonical.fingerprint)return {error:"IDEMPOTENCY_CONFLICT",status:409};return this.result(c,existing);}
 await c.query("INSERT INTO effectbind.authorization_requests(request_id,caller,idempotency_key,fingerprint,scope,package,state) VALUES($1,$2,$3,$4,$5,$6,'RECEIVED')",[request.requestId,caller,idempotencyKey,canonical.fingerprint,request.scope,request]);
 await audit(c,"request_received",{requestId:request.requestId,caller,fingerprint:canonical.fingerprint});
 const reject=async reason=>{await c.query("UPDATE effectbind.authorization_requests SET state='REJECTED',rejection_code=$2 WHERE request_id=$1",[request.requestId,reason]);await audit(c,"credential_rejected",{requestId:request.requestId,reason});return {requestId:request.requestId,state:"REJECTED",error:reason,status:409};};
 const collision=await c.query("SELECT credential_id FROM effectbind.authorization_credentials WHERE chain_id=$1 AND safe=$2 AND safe_nonce=$3",[request.tx.chainId,request.tx.safe,request.tx.nonce]);if(collision.rowCount)return reject("SAFE_NONCE_CONFLICT");
 const t=await trust(c,request.scope);const options=this.options(request,t);
 await c.query("UPDATE effectbind.authorization_requests SET state='VERIFYING' WHERE request_id=$1",[request.requestId]);
 this.hit("verifier");const verifyStarted=performance.now();const verdict=await verifyProof(request.proof,options);const verificationMs=performance.now()-verifyStarted;
 await audit(c,"proof_verified",{requestId:request.requestId,status:verdict.status,decision:verdict.decision});
 if(verdict.status!=="VALID"||verdict.decision!=="PASS")return reject("PROOF_INVALID");this.hit("after_verification");
 // registration() independently verifies again. Correctness before optimization in V1.
 const reg=await registration(request.proof,options);
 const validUntil=BigInt(request.validUntil)<BigInt(reg.credential[8])?request.validUntil:reg.credential[8];
 const chainNow=BigInt((await options.provider.block()).timestamp);if(BigInt(validUntil)<=chainNow)return reject("EXPIRED");
 reg.credential[8]=validUntil;
 const credentialId=reg.credential[0];
 const keyMetadata=await this.signer.getPublicMetadata(t.active.key_id);if(keyMetadata.publicKey!==t.active.public_key)fail("SIGNER_KEY_MISMATCH",503);
 await c.query("UPDATE effectbind.authorization_requests SET state='VERIFIED_PASS' WHERE request_id=$1",[request.requestId]);
 const body={version:1,credentialId,caller,scope:request.scope,requestId:request.requestId,requestFingerprint:canonical.fingerprint,binding:canonical.binding,keyId:t.active.key_id,issuerEpoch:t.active.epoch,runtimeEpoch:t.epoch.epoch,validUntil,registration:reg.credential};
 this.hit("before_signature");const signature=await this.signer.sign(t.active.key_id,body);this.hit("after_signature");
 if(!checkSignature(body,signature,t.active.public_key))fail("SIGNER_INVALID",503);
 // Recheck time at the end of the critical section; lifecycle writers use the same scope lock.
 const finalTrust=await trust(c,request.scope);if(finalTrust.active.key_id!==t.active.key_id||finalTrust.epoch.epoch!==t.epoch.epoch)fail("TRUST_CHANGED");
 if(BigInt((await options.provider.block()).timestamp)>=BigInt(validUntil))return reject("EXPIRED");
 this.hit("before_credential_insert");
 await c.query("INSERT INTO effectbind.authorization_credentials(credential_id,request_id,scope,chain_id,safe,safe_nonce,safe_tx_hash,key_id,runtime_epoch,body,signature,state,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'ISSUED',now()+($12::integer*interval '1 second'))",[credentialId,request.requestId,request.scope,request.tx.chainId,request.tx.safe,request.tx.nonce,canonical.binding.safeTxHash,t.active.key_id,t.epoch.epoch,body,signature,Number(BigInt(validUntil)-chainNow)]);
 this.hit("after_credential_insert");await c.query("UPDATE effectbind.authorization_requests SET state='ISSUED' WHERE request_id=$1",[request.requestId]);
 await audit(c,"credential_issued",{requestId:request.requestId,credentialId,keyId:t.active.key_id,safe:request.tx.safe,nonce:request.tx.nonce,safeTxHash:canonical.binding.safeTxHash});this.hit("before_commit");
 return {requestId:request.requestId,credentialId,state:"ISSUED",executable:false,metrics:{verificationMs,transactionMs:performance.now()-started},credential:{body,signature}};
 });if(result?.metrics)result.metrics.issuanceMs=performance.now()-started;return result;}catch(error){if(error.code==="23505")return {error:"DURABLE_CONFLICT",status:409};throw error;}
 }
 async result(c,request){if(request.state==="REJECTED")return {requestId:request.request_id,state:"REJECTED",error:request.rejection_code,status:409};let row=(await c.query("SELECT * FROM effectbind.authorization_credentials WHERE request_id=$1",[request.request_id])).rows[0];if(!row)fail("ISSUANCE_INCOMPLETE",503);
 let eligible=false;
 if(["ISSUED","REGISTERED"].includes(row.state)){try{const {p}=await this.validRow(c,row,request.package);if(await nonce(p,row.safe)!==row.safe_nonce)fail("NONCE_CHANGED");eligible=row.state==="REGISTERED"&&BigInt(await call(p,this.scope(row.scope).guard,abi("status(bytes32)",row.safe_tx_hash)))===1n;}catch(error){if(error.code==="EXPIRED")row=await transition(c,row,"EXPIRED","service","EXPIRY_CHECK");}}
 return {requestId:request.request_id,credentialId:row.credential_id,state:row.state,executable:eligible,credential:["ISSUED","REGISTERED"].includes(row.state)?{body:row.body,signature:row.signature}:undefined};
 }
 async get(caller,id,kind="credential"){
 const rows=kind==="request"?await this.pool.query("SELECT * FROM effectbind.authorization_requests WHERE request_id=$1 AND caller=$2",[id,caller]):await this.pool.query("SELECT r.* FROM effectbind.authorization_requests r JOIN effectbind.authorization_credentials c ON c.request_id=r.request_id WHERE c.credential_id=$1 AND r.caller=$2",[id,caller]);const r=rows.rows[0];if(!r)fail("NOT_FOUND",404);return transaction(this.pool,r.scope,c=>this.result(c,r));
 }
 async revoke(caller,id,reason){const r=(await this.pool.query("SELECT c.* FROM effectbind.authorization_credentials c JOIN effectbind.authorization_requests r ON r.request_id=c.request_id WHERE c.credential_id=$1 AND r.caller=$2",[id,caller])).rows[0];if(!r)fail("NOT_FOUND",404);return transaction(this.pool,r.scope,async c=>{const row=(await c.query("SELECT * FROM effectbind.authorization_credentials WHERE credential_id=$1",[id])).rows[0];if(row.state==="REVOKED")return {credentialId:id,state:row.state};if(!["ISSUED","REGISTERING","REGISTERED"].includes(row.state))fail("TERMINAL_STATE");await transition(c,row,"REVOKED",caller,reason);return {credentialId:id,state:"REVOKED",onChainRevocationPending:row.state!=="ISSUED"};});}
}

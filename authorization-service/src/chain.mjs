import {abi,call,send} from "../../official-safe/js/rpc.mjs";
import {verify as verifyProof} from "../../official-safe/js/authorization.mjs";
import {JsonRpcEvmEvidenceProvider} from "../../reference-evidence/src/provider.mjs";
import {transaction,audit,transition} from "./database.mjs";
import {fail} from "./model.mjs";
const topic=async(p,s)=>p.rpc("web3_sha3",[`0x${Buffer.from(s).toString("hex")}`]);
export const registrationData=row=>abi("register(address,uint256,bytes32,uint8,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint256,uint256,uint256,uint8))",row.safe,row.chain_id,row.safe_tx_hash,1,`(${row.body.registration.join(",")})`);
export class Reconciler {
 constructor(service){this.service=service;this.pool=service.pool;}
 async row(id,db=this.pool){const row=(await db.query("SELECT c.*,r.package FROM effectbind.authorization_credentials c JOIN effectbind.authorization_requests r ON c.request_id=r.request_id WHERE c.credential_id=$1",[id])).rows[0];if(!row)fail("NOT_FOUND",404);return row;}
 provider(row){return new JsonRpcEvmEvidenceProvider({rpcUrl:this.service.scope(row.scope).rpcUrl});}
 async receipt(p,hash){const r=await p.rpc("eth_getTransactionReceipt",[hash]);if(!r||r.status!=="0x1")fail("CHAIN_RECEIPT_UNAVAILABLE",503);const block=await p.rpc("eth_getBlockByNumber",[r.blockNumber,false]);if(!block||block.hash!==r.blockHash)fail("NONCANONICAL_RECEIPT",503);return r;}
 async quarantine(row,reason){await transaction(this.pool,row.scope,async c=>{await c.query("INSERT INTO effectbind.scope_holds(scope,reason) VALUES($1,$2) ON CONFLICT(scope) DO NOTHING",[row.scope,reason]);await audit(c,"reconciliation_conflict",{credentialId:row.credential_id,reason});});}
 async registrationLog(row){const p=this.provider(row);const logs=await p.rpc("eth_getLogs",[{address:this.service.scope(row.scope).guard,fromBlock:`0x${BigInt(row.package.proof.prediction.anchor.number).toString(16)}`,toBlock:"latest",topics:[await topic(p,"Registered(bytes32,bytes32,bytes32)"),row.safe_tx_hash,row.credential_id]}]);if(logs.length>1)fail("AMBIGUOUS_REGISTRATION",503);return logs[0];}
 async register(id){let row=await this.row(id);
 await transaction(this.pool,row.scope,async c=>{await this.service.nodeLock(c,row.scope);row=await this.row(id,c);if(row.state!=="ISSUED")fail("NOT_ISSUED");const {t}=await this.service.validRow(c,row,row.package);const verdict=await verifyProof(row.package.proof,this.service.options(row.package,t));if(verdict.status!=="VALID")fail("PROOF_INVALID");
 await transition(c,row,"REGISTERING","worker","REGISTRATION_REQUESTED");await c.query("INSERT INTO effectbind.chain_registrations(credential_id,chain_id,safe,guard,status) VALUES($1,$2,$3,$4,'REQUESTED')",[id,row.chain_id,row.safe,this.service.scope(row.scope).guard]);await audit(c,"registration_requested",{credentialId:id});});
 return this.resume(id);
 }
 async resume(id){let row=await this.row(id);const p=this.provider(row);const existing=await this.registrationLog(row);if(existing)return this.confirmRegistration(id,existing.transactionHash);
 let shouldSend=false;
 await transaction(this.pool,row.scope,async c=>{await this.service.nodeLock(c,row.scope);row=await this.row(id,c);const reg=(await c.query("SELECT * FROM effectbind.chain_registrations WHERE credential_id=$1",[id])).rows[0];if(!reg||reg.status!=="REQUESTED"||row.state!=="REGISTERING")return;
 await this.service.validRow(c,row,row.package);
 if(BigInt(await call(p,this.service.scope(row.scope).guard,abi("status(bytes32)",row.safe_tx_hash)))!==0n)fail("CHAIN_REGISTRATION_UNCERTAIN",503);
 // Durable uncertainty precedes the network side effect. A crash never blindly retries a broadcast.
 await c.query("UPDATE effectbind.chain_registrations SET status='UNCERTAIN' WHERE credential_id=$1",[id]);await audit(c,"registration_submitting",{credentialId:id});shouldSend=true;});
 if(!shouldSend)return {state:"REGISTERING",uncertain:true};
 try{
 // Revocation and submission share the same DB scope lock, establishing a linearizable boundary.
 const receipt=await transaction(this.pool,row.scope,async c=>{await this.service.nodeLock(c,row.scope);row=await this.row(id,c);if(row.state!=="REGISTERING")fail("REGISTRATION_REVOKED");const {t}=await this.service.validRow(c,row,row.package);this.service.hit("registration_submission");const r=await send(p,t.epoch.authorizer,t.epoch.guard,registrationData(row));this.service.hit("after_registration_submission");await c.query("UPDATE effectbind.chain_registrations SET status=$2,tx_hash=$3 WHERE credential_id=$1",[id,r.status==="0x1"?"SUBMITTED":"FAILED",r.transactionHash]);await audit(c,"registration_submitted",{credentialId:id,txHash:r.transactionHash,status:r.status});return r;});
 if(receipt.status!=="0x1")fail("REGISTRATION_FAILED",503);return this.confirmRegistration(id,receipt.transactionHash);
 }catch{ return {state:"REGISTERING",uncertain:true}; }
 }
 async confirmRegistration(id,hash){const row=await this.row(id),p=this.provider(row);const r=await this.receipt(p,hash);const guard=this.service.scope(row.scope).guard;
 const log=r.logs.find(l=>l.address===guard&&l.topics[1]===row.safe_tx_hash&&l.topics[2]===id&&l.data===row.body.registration[1]);
 if(!log||log.topics[0]!==await topic(p,"Registered(bytes32,bytes32,bytes32)"))fail("REGISTRATION_LOG_MISMATCH");
 const tx=await p.rpc("eth_getTransactionByHash",[hash]);const epoch=(await this.pool.query("SELECT * FROM effectbind.runtime_authorizer_epochs WHERE scope=$1 AND epoch=$2",[row.scope,row.runtime_epoch])).rows[0];
 if(tx.to!==guard||tx.from!==epoch.authorizer||tx.input!==registrationData(row))fail("REGISTRATION_TX_MISMATCH");
 return transaction(this.pool,row.scope,async c=>{const current=await this.row(id,c);const prior=(await c.query("SELECT * FROM effectbind.chain_registrations WHERE credential_id=$1",[id])).rows[0];if(prior?.status==="CONFIRMED"){if(prior.tx_hash!==hash||prior.block_hash!==r.blockHash)fail("REGISTRATION_CONFLICT");return {state:current.state};}
 if(current.state!=="REGISTERING")fail("REGISTRATION_STATE_CONFLICT");
 await c.query("UPDATE effectbind.chain_registrations SET status='CONFIRMED',tx_hash=$2,block_number=$3,block_hash=$4,log_index=$5 WHERE credential_id=$1",[id,hash,BigInt(r.blockNumber).toString(),r.blockHash,Number(BigInt(log.logIndex))]);await transition(c,current,"REGISTERED","chain","REGISTRATION_CONFIRMED");await audit(c,"registration_confirmed",{credentialId:id,txHash:hash,blockHash:r.blockHash});return {state:"REGISTERED"};});
 }
 async execution(id,hash){const row=await this.row(id),p=this.provider(row);const r=await this.receipt(p,hash);const guard=this.service.scope(row.scope).guard;
 const log=r.logs.find(l=>l.address===guard&&l.topics[1]===row.safe_tx_hash&&l.topics[0]);if(!log)fail("EXECUTION_LOG_MISSING");
 const finalTopic=await topic(p,"Finalized(bytes32,bool,bool)");const final=r.logs.find(l=>l.address===guard&&l.topics[0]===finalTopic&&l.topics[1]===row.safe_tx_hash);
 const admittedTopic=await topic(p,"Admitted(bytes32,uint256,uint256)");const admitted=r.logs.find(l=>l.address===guard&&l.topics[0]===admittedTopic&&l.topics[1]===row.safe_tx_hash);
 if(!final||!admitted||BigInt(admitted.logIndex)>=BigInt(final.logIndex)||BigInt(`0x${final.data.slice(66)}`)!==0n)fail("EXECUTION_BINDING");
 if(BigInt(`0x${admitted.data.slice(2,66)}`).toString()!==row.safe_nonce||BigInt(`0x${admitted.data.slice(66)}`)!==BigInt(row.safe_nonce)+1n)fail("EXECUTION_NONCE");
 const success=BigInt(`0x${final.data.slice(2,66)}`)===1n;
 const safeEvent=await topic(p,success?"ExecutionSuccess(bytes32,uint256)":"ExecutionFailure(bytes32,uint256)");if(!r.logs.some(l=>l.address===row.safe&&l.topics[0]===safeEvent&&l.topics[1]===row.safe_tx_hash))fail("SAFE_EXECUTION_EVENT");
 return transaction(this.pool,row.scope,async c=>{const current=await this.row(id,c);const duplicate=(await c.query("SELECT * FROM effectbind.chain_execution_events WHERE chain_id=$1 AND tx_hash=$2 AND log_index=$3",[row.chain_id,hash,Number(BigInt(final.logIndex))])).rows[0];if(duplicate){if(duplicate.block_hash!==r.blockHash||duplicate.credential_id!==id)fail("EVENT_CONFLICT");return {state:current.state};}
 const reg=(await c.query("SELECT status FROM effectbind.chain_registrations WHERE credential_id=$1",[id])).rows[0];if(reg?.status!=="CONFIRMED"||current.state!=="REGISTERED"){await audit(c,"reconciliation_conflict",{credentialId:id,reason:"OUT_OF_ORDER"});return {state:current.state,error:"OUT_OF_ORDER"};}
 await c.query("INSERT INTO effectbind.chain_execution_events VALUES($1,$2,$3,$4,$5,$6,$7,$8)",[row.chain_id,hash,r.blockHash,BigInt(r.blockNumber).toString(),Number(BigInt(final.logIndex)),id,row.safe_tx_hash,success]);
 const consumed=await transition(c,current,"CONSUMED","chain","GUARD_ADMITTED");this.service.hit("before_reconciliation_commit");const finalState=success?"FINALIZED_SUCCESS":"FINALIZED_FAILURE";await transition(c,consumed,finalState,"chain","GUARD_FINALIZED");return {state:finalState};});
 }
 async revokeOnChain(id){
 const row=await this.row(id),p=this.provider(row);if(row.state!=="REVOKED")fail("NOT_REVOKED");
 return transaction(this.pool,row.scope,async c=>{
 await this.service.nodeLock(c,row.scope);const cfg=this.service.scope(row.scope);
 const state=BigInt(await call(p,cfg.guard,abi("status(bytes32)",row.safe_tx_hash)));
 if(state===5n)return {onChainBlocked:true};
 if(state===0n){
 const reg=(await c.query("SELECT status FROM effectbind.chain_registrations WHERE credential_id=$1",[id])).rows[0];
 // No current registration is not proof that a timed-out broadcast can never arrive.
 const pending=Boolean(reg&&!["REQUESTED","FAILED"].includes(reg.status));
 return {onChainBlocked:!pending,onChainRevocationPending:pending};
 }
 if(state!==1n){await audit(c,"reconciliation_conflict",{credentialId:id,reason:"REVOCATION_AFTER_CHAIN_USE"});return {onChainBlocked:false};}
 const authorizer=`0x${(await call(p,cfg.guard,abi("authorizer()"))).slice(-40)}`;
 const r=await send(p,authorizer,cfg.guard,abi("revoke(bytes32)",row.safe_tx_hash));
 if(r.status!=="0x1"||BigInt(await call(p,cfg.guard,abi("status(bytes32)",row.safe_tx_hash)))!==5n)fail("CHAIN_REVOCATION_FAILED",503);
 await audit(c,"credential_revoked_on_chain",{credentialId:id,txHash:r.transactionHash});return {onChainBlocked:true};
 });}
 async tick(){const rows=(await this.pool.query("SELECT * FROM effectbind.authorization_credentials WHERE state IN ('REGISTERING','REGISTERED','REVOKED','FINALIZED_SUCCESS','FINALIZED_FAILURE') ORDER BY last_checked_at,issued_at,credential_id LIMIT 100")).rows;
 for(const row of rows)try{const p=this.provider(row);const reg=(await this.pool.query("SELECT * FROM effectbind.chain_registrations WHERE credential_id=$1",[row.credential_id])).rows[0];
 if(reg?.status==="CONFIRMED"){const canonical=await p.rpc("eth_getBlockByNumber",[`0x${BigInt(reg.block_number).toString(16)}`,false]);if(!canonical||canonical.hash!==reg.block_hash){await this.quarantine(row,"REGISTRATION_CANONICALITY_LOST");continue;}}
 const executions=(await this.pool.query("SELECT block_number,block_hash FROM effectbind.chain_execution_events WHERE credential_id=$1",[row.credential_id])).rows;
 let lost=false;for(const event of executions){const canonical=await p.rpc("eth_getBlockByNumber",[`0x${BigInt(event.block_number).toString(16)}`,false]);if(!canonical||canonical.hash!==event.block_hash){await this.quarantine(row,"EXECUTION_CANONICALITY_LOST");lost=true;break;}}if(lost)continue;
 if(row.state==="REGISTERING")await this.resume(row.credential_id);
 if(row.state==="REVOKED")await this.revokeOnChain(row.credential_id);
 if(row.state==="REGISTERED"){const logs=await p.rpc("eth_getLogs",[{address:this.service.scope(row.scope).guard,fromBlock:`0x${BigInt(reg.block_number).toString(16)}`,toBlock:"latest",topics:[await topic(p,"Finalized(bytes32,bool,bool)"),row.safe_tx_hash]}]);for(const log of logs)await this.execution(row.credential_id,log.transactionHash);}
 }catch{ /* durable state remains unresolved; no optimistic success or blind rebroadcast */ }finally{await this.pool.query("UPDATE effectbind.authorization_credentials SET last_checked_at=clock_timestamp() WHERE credential_id=$1",[row.credential_id]);}}
}

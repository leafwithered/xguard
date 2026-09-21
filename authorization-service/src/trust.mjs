import {createPublicKey} from "node:crypto";
import {transaction,audit,transition} from "./database.mjs";
import {fail,exact} from "./model.mjs";
export async function trust(c,scope){
 if((await c.query("SELECT scope FROM effectbind.scope_holds WHERE scope=$1",[scope])).rowCount)fail("SCOPE_QUARANTINED",503);
 const keys=(await c.query("SELECT *,not_before<=now() AND not_after>now() AS timely FROM effectbind.issuer_keys WHERE scope=$1",[scope])).rows;
 const active=keys.filter(k=>k.status==="ACTIVE"&&k.timely);
 const epochs=(await c.query("SELECT * FROM effectbind.runtime_authorizer_epochs WHERE scope=$1 AND status='ACTIVE'",[scope])).rows;
 if(active.length!==1||epochs.length!==1)fail("TRUST_UNAVAILABLE",503);
 return {active:active[0],keys,epoch:epochs[0],trustedIssuers:new Map(keys.filter(k=>k.timely&&["ACTIVE","RETIRING"].includes(k.status)).map(k=>[k.key_id,{publicKey:createPublicKey(k.public_key),revoked:false,authorizer:epochs[0].authorizer,profileId:"ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1"}]))};
}
export async function addKey(pool,scope,k){
 exact(k,["version","keyId","issuerId","epoch","publicKey","notBefore","notAfter"]);
 if(k.version!==1||![scope,k.keyId,k.issuerId].every(v=>typeof v==="string"&&/^[-a-zA-Z0-9_.:]{1,96}$/.test(v))||!Number.isSafeInteger(k.epoch)||k.epoch<1||!Number.isFinite(Date.parse(k.notBefore))||!Number.isFinite(Date.parse(k.notAfter))||Date.parse(k.notAfter)<=Date.parse(k.notBefore))fail("INVALID_KEY_METADATA",400);
 if(createPublicKey(k.publicKey).asymmetricKeyType!=="ed25519"||k.publicKey.includes("PRIVATE"))fail("INVALID_PUBLIC_KEY",400);
 return transaction(pool,scope,async c=>{await c.query("INSERT INTO effectbind.issuer_keys(key_id,issuer_id,scope,algorithm,public_key,epoch,status,not_before,not_after) VALUES($1,$2,$3,'Ed25519',$4,$5,'PENDING',$6,$7)",[k.keyId,k.issuerId,scope,k.publicKey,k.epoch,k.notBefore,k.notAfter]);await audit(c,"key_added",{scope,keyId:k.keyId,epoch:String(k.epoch)});});
}
export async function activateKey(pool,scope,keyId){return transaction(pool,scope,async c=>{
 const key=(await c.query("SELECT * FROM effectbind.issuer_keys WHERE scope=$1 AND key_id=$2 AND status='PENDING' AND not_before<=now() AND not_after>now()",[scope,keyId])).rows[0];if(!key)fail("KEY_NOT_PENDING");
 const prior=(await c.query("SELECT coalesce(max(epoch),0) AS epoch FROM effectbind.issuer_keys WHERE scope=$1 AND status<>'PENDING'",[scope])).rows[0];if(BigInt(key.epoch)<=BigInt(prior.epoch))fail("KEY_EPOCH_ROLLBACK");
 await c.query("UPDATE effectbind.issuer_keys SET status='RETIRING' WHERE scope=$1 AND status='ACTIVE'",[scope]);
 await c.query("UPDATE effectbind.issuer_keys SET status='ACTIVE' WHERE key_id=$1",[keyId]);await audit(c,"key_activated_or_rotated",{scope,keyId,epoch:key.epoch});
});}
export async function revokeKey(pool,scope,keyId,reason){return transaction(pool,scope,async c=>{
 const r=await c.query("UPDATE effectbind.issuer_keys SET status='REVOKED',revoked_at=now(),reason=$3 WHERE scope=$1 AND key_id=$2 AND status<>'REVOKED' RETURNING key_id",[scope,keyId,reason]);
 if(!r.rowCount)return;
 const rows=(await c.query("SELECT c.* FROM effectbind.authorization_credentials c JOIN effectbind.authorization_requests r ON c.request_id=r.request_id WHERE c.scope=$1 AND (c.key_id=$2 OR r.package->'proof'->>'issuerId'=$2) AND c.state IN ('ISSUED','REGISTERING','REGISTERED')",[scope,keyId])).rows;
 for(const row of rows)await transition(c,row,"REVOKED","operator",reason);
 await audit(c,"key_revoked",{scope,keyId,reason,credentials:rows.map(r=>r.credential_id)});
});}
export async function runtimeEpoch(pool,scope,record){return transaction(pool,scope,async c=>{
 const prior=(await c.query("SELECT coalesce(max(epoch),0) AS epoch FROM effectbind.runtime_authorizer_epochs WHERE scope=$1",[scope])).rows[0];
 const current=(await c.query("SELECT * FROM effectbind.runtime_authorizer_epochs WHERE scope=$1 AND status='ACTIVE'",[scope])).rows[0];
 if(current&&current.epoch===String(record.epoch)&&current.safe===record.safe&&current.guard===record.guard&&current.authorizer===record.authorizer&&current.chain_id===String(record.chainId))return;
 if(BigInt(record.epoch)<=BigInt(prior.epoch))fail("RUNTIME_EPOCH_ROLLBACK");
 await c.query("UPDATE effectbind.runtime_authorizer_epochs SET status='REVOKED' WHERE scope=$1 AND status='ACTIVE'",[scope]);
 await c.query("INSERT INTO effectbind.runtime_authorizer_epochs(scope,epoch,chain_id,safe,guard,authorizer,status) VALUES($1,$2,$3,$4,$5,$6,'ACTIVE')",[scope,record.epoch,record.chainId,record.safe,record.guard,record.authorizer]);
 const old=(await c.query("SELECT * FROM effectbind.authorization_credentials WHERE scope=$1 AND runtime_epoch<>$2 AND state IN ('ISSUED','REGISTERING','REGISTERED')",[scope,record.epoch])).rows;
 for(const row of old)await transition(c,row,"REVOKED","operator","RUNTIME_EPOCH_REVOKED");await audit(c,"runtime_authorizer_changed",{scope,...record});
});}

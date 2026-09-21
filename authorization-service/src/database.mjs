import pg from "pg";
import {readFile} from "node:fs/promises";
import {randomUUID} from "node:crypto";
import {performance} from "node:perf_hooks";
import {fingerprint} from "../../reference-kernel/src/canonicalize.mjs";
export const poolFor=url=>{if(typeof url!=="string"||!/^postgres(?:ql)?:\/\//.test(url))throw new Error("EXPLICIT_DATABASE_URL_REQUIRED");const pool=new pg.Pool({connectionString:url,max:8,connectionTimeoutMillis:30000,idleTimeoutMillis:10000,statement_timeout:45000,application_name:"effectbind-v1"});pool.on("error",()=>{});return pool;};
export async function migrate(pool) {
 const exists=await pool.query("SELECT to_regclass('effectbind.schema_migrations') AS relation");
 if(!exists.rows[0].relation)await pool.query(await readFile(new URL("../migrations/001_service.sql",import.meta.url),"utf8"));
 await schemaCurrent(pool);
}
export async function schemaCurrent(db) {const r=await db.query("SELECT max(version) AS version FROM effectbind.schema_migrations");if(r.rows[0].version!==1)throw new Error("SCHEMA_INCOMPATIBLE");}
export async function transaction(pool,scope,fn) {
 const c=await pool.connect();const started=performance.now();try {await c.query("BEGIN ISOLATION LEVEL READ COMMITTED");await c.query("SET LOCAL lock_timeout='40s'");await c.query("SET LOCAL idle_in_transaction_session_timeout='45s'");
 // Every issuance, revocation, rotation and reconciliation for this trust scope follows this lock order.
 await c.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",[scope]);
 const result=await fn(c);await c.query("COMMIT");if(result?.metrics)result.metrics.transactionMs=performance.now()-started;return result;
 }catch(error){await c.query("ROLLBACK").catch(()=>{});throw error;}finally{c.release();}
}
export async function audit(c,type,fields={}) {
 const head=(await c.query("SELECT sequence,hash FROM effectbind.audit_head WHERE singleton=1 FOR UPDATE")).rows[0];
 const seq=(BigInt(head.sequence)+1n).toString();const eventId=randomUUID();
 const body={...fields,version:1,eventId,type,timestamp:new Date().toISOString()};const hash=fingerprint({sequence:seq,previousHash:head.hash,body});
 await c.query("INSERT INTO effectbind.audit_events VALUES($1,$2,1,$3,$4,$5)",[seq,eventId,head.hash,hash,body]);
 await c.query("UPDATE effectbind.audit_head SET sequence=$1,hash=$2 WHERE singleton=1",[seq,hash]);
}
export async function verifyAudit(db) {
 const c=await db.connect();try{await c.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");const rows=(await c.query("SELECT * FROM effectbind.audit_events ORDER BY sequence")).rows;let previous="GENESIS",sequence=0n;
 for(const row of rows){sequence++;if(row.sequence!==sequence.toString()||row.previous_hash!==previous||row.hash!==fingerprint({sequence:row.sequence,previousHash:previous,body:row.body}))throw new Error("AUDIT_INTEGRITY");previous=row.hash;}
 const head=(await c.query("SELECT * FROM effectbind.audit_head WHERE singleton=1")).rows[0];if(head.hash!==previous||head.sequence!==sequence.toString())throw new Error("AUDIT_HEAD");await c.query("COMMIT");return {count:rows.length,hash:previous};
 }catch(e){await c.query("ROLLBACK");throw e;}finally{c.release();}
}
export async function transition(c,row,next,actor,reason) {
 if(row.state===next)return row;
 await c.query("UPDATE effectbind.authorization_credentials SET state=$1 WHERE credential_id=$2",[next,row.credential_id]);
 await c.query("INSERT INTO effectbind.credential_events VALUES($1,$2,$3,$4,$5,$6,now())",[randomUUID(),row.credential_id,row.state,next,actor,reason]);
 await audit(c,"credential_transition",{credentialId:row.credential_id,previousState:row.state,state:next,actor,reason});return {...row,state:next};
}

import {createServer} from "node:http";
import {authMatches,correlation,ServiceError,exact,fail,digest} from "./model.mjs";
export async function listen(service,{port=0,log=()=>{}}={}) {
 if(!Array.isArray(service.config.callers)||service.config.callers.length===0||service.config.callers.some(c=>!c.id||!Array.isArray(c.scopes)||!c.scopes.length||!(/^[0-9a-f]{64}$/).test(c.tokenHash)||c.tokenHash===digest("")))fail("INVALID_CALLER_CONFIGURATION",503);
 const server=createServer(async(req,res)=>{
 const requestId=correlation();res.setHeader("content-type","application/json");res.setHeader("x-request-id",requestId);res.setHeader("cache-control","no-store");
 const reply=(status,body)=>{if(!res.destroyed&&!res.writableEnded){res.writeHead(status);res.end(JSON.stringify({...body,correlationId:requestId}));}};
 const timeout=setTimeout(()=>reply(504,{error:{code:"REQUEST_TIMEOUT"}}),40000);timeout.unref();
 try{
 const path=new URL(req.url,"http://localhost").pathname;
 if(req.method==="GET"&&path==="/health"){reply(200,{alive:true});return;}
 if(req.method==="GET"&&path==="/ready"){const ready=await service.ready();reply(ready?200:503,{ready});return;}
 const header=req.headers.authorization??"";const token=header.startsWith("Bearer ")?header.slice(7):"";
 const caller=service.config.callers.find(c=>authMatches(token,c.tokenHash));if(!caller)fail("UNAUTHENTICATED",401);
 let body;
 if(req.method==="POST"){
 if(req.headers["content-type"]?.split(";")[0]!=="application/json")fail("CONTENT_TYPE",415);
 if(Number(req.headers["content-length"]??0)>524288)fail("BODY_TOO_LARGE",413);
 const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>524288)fail("BODY_TOO_LARGE",413);chunks.push(chunk);}
 try{body=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));}catch{fail("INVALID_JSON",400);}
 }
 let result;
 if(req.method==="POST"&&path==="/v1/authorizations"){
 if(!caller.scopes.includes(body?.scope))fail("SCOPE_FORBIDDEN",403);
 result=await service.issue(caller.id,req.headers["idempotency-key"],body);
 }else if(req.method==="GET"&&/^\/v1\/authorizations\/[0-9a-f-]{36}$/.test(path))result=await service.get(caller.id,path.split("/").at(-1),"request");
 else if(req.method==="GET"&&/^\/v1\/credentials\/0x[0-9a-f]{64}$/.test(path))result=await service.get(caller.id,path.split("/").at(-1));
 else if(req.method==="POST"&&/^\/v1\/credentials\/0x[0-9a-f]{64}\/revoke$/.test(path)){
 exact(body,["reason"]);if(typeof body.reason!=="string"||!/^[-A-Z0-9_]{1,96}$/.test(body.reason))fail("INVALID_REASON",400);result=await service.revoke(caller.id,path.split("/")[3],body.reason);
 }else fail("NOT_FOUND",404);
 if(result.error)reply(result.status??409,{error:{code:result.error},state:result.state,requestId:result.requestId});else reply(200,result);
 const binding=result.credential?.body?.binding;
 log({requestId,authorizationId:result.requestId??null,credentialId:result.credentialId??null,safe:binding?.safe??null,safeNonce:binding?.nonce??null,safeTxHash:binding?.safeTxHash??null,state:result.state??null,result:result.error??"OK"});
 }catch(error){const known=error instanceof ServiceError;reply(known?error.status:503,{error:{code:known?error.code:"DEPENDENCY_UNAVAILABLE"}});log({requestId,result:known?error.code:"DEPENDENCY_UNAVAILABLE"});}
 finally{clearTimeout(timeout);}
 });
 server.requestTimeout=40000;server.headersTimeout=10000;server.maxRequestsPerSocket=100;
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
 return {url:`http://127.0.0.1:${server.address().port}`,server,close:()=>new Promise(r=>{server.close(r);server.closeIdleConnections();})};
}

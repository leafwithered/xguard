import {readFile} from "node:fs/promises";
import {poolFor} from "./database.mjs";
import {LocalFileSigner} from "./signer.mjs";
import {AuthorizationService} from "./service.mjs";
import {Reconciler} from "./chain.mjs";
import {listen} from "./http.mjs";
if(process.env.EFFECTBIND_RUNTIME_MODE!=="LOCAL_CONTROLLED_TEST")throw new Error("EXPLICIT_LOCAL_CONTROLLED_TEST_MODE_REQUIRED");
const config=JSON.parse(await readFile(process.env.EFFECTBIND_SERVICE_CONFIG,"utf8"));
const pool=poolFor(process.env.EFFECTBIND_DATABASE_URL);
const service=new AuthorizationService({pool,config,signer:new LocalFileSigner(process.env.EFFECTBIND_SIGNER_FILE),fault:process.env.EFFECTBIND_TEST_MODE==="1"?process.env.EFFECTBIND_TEST_FAULT:null});
const http=await listen(service,{port:Number(process.env.PORT??0),log:entry=>console.log(JSON.stringify(entry))});
const reconciler=new Reconciler(service);let stopping=false,busy=null;
const timer=setInterval(()=>{if(!stopping&&!busy){busy=reconciler.tick().catch(()=>{}).finally(()=>{busy=null;});}},1000);timer.unref();
console.log(JSON.stringify({listening:http.url,pid:process.pid}));
async function stop(){if(stopping)return;stopping=true;clearInterval(timer);await http.close();if(busy)await busy;await pool.end();process.exitCode=0;}
process.on("SIGTERM",()=>void stop());process.on("SIGINT",()=>void stop());process.on("message",m=>{if(m==="shutdown")void stop().then(()=>process.disconnect?.());});

import {fork} from "node:child_process";
export async function serviceProcess(env){
 const child=fork(new URL("../src/main.mjs",import.meta.url),[],{env:{...process.env,EFFECTBIND_RUNTIME_MODE:"LOCAL_CONTROLLED_TEST",...env},stdio:["ignore","pipe","pipe","ipc"],windowsHide:true});let output="";
 child.stdout.on("data",b=>{output+=b;});child.stderr.on("data",b=>{output+=b;});
 const url=await new Promise((resolve,reject)=>{const timeout=setTimeout(()=>reject(new Error("SERVICE_START_TIMEOUT")),15000);child.once("exit",()=>{clearTimeout(timeout);reject(new Error("SERVICE_START_FAILED"));});child.stdout.on("data",()=>{const match=output.match(/"listening":"([^"]+)"/);if(match){clearTimeout(timeout);resolve(match[1]);}});});
 return {child,url,output:()=>output,stop:()=>new Promise(resolve=>{if(child.exitCode!==null)return resolve();child.once("exit",resolve);child.send("shutdown");}),kill:()=>new Promise(resolve=>{child.once("exit",resolve);child.kill();})};
}

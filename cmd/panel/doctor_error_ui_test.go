package main

import "testing"

func TestDoctorRepairProxyErrors(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function doctorFix(", "async function doctorReport(")+`
 const assert=require('node:assert/strict'),tr=r=>r,BASE='/lab',id='node-camo:b',doctorRepairs=new Set();
 const lastDoctor={checks:[{name:'fixture',id,status:'error',fixable:true}]};
 let count=0,probes=0,notice,response;
 const askPanel=async()=>true,toast=(text,ok=true)=>notice={text,ok},runDoctor=()=>probes++;
 const fetchWithTimeout=async(url,opt)=>{assert.equal(opt.method,'POST');count++;return response};
 (async()=>{
 for(const [reply,want,ok] of [
  [new Response('<html>PRIVATE</html>',{headers:{'Content-Type':'text/html'}}),/HTML.*API/,false],
  [Response.json({ok:false,error:'Certbot: отказ'},{status:502}),/Certbot: отказ/,false],
  [Response.json({ok:true},{status:504}),/504/,false],
  [Response.json({ok:true}),/восстановлен/,true]]){
   response=reply;await doctorFix(id,{});assert.equal(notice.ok,ok);assert.match(notice.text,want);assert.doesNotMatch(notice.text,/PRIVATE|Unexpected token/);
  }
  assert.equal(count,4);assert.equal(probes,4);
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

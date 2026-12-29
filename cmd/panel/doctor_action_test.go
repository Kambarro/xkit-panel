package main

import "testing"

func TestDoctorConfirmedRepair(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function confirmedApplyResult(", "async function openNodeHub(")+uiFunctionBetween(t, "function doctorTitle(", "function toggleDoctorDetails()")+uiFunctionBetween(t, "async function doctorFix(", "async function doctorReport(")+`
 const assert=require('node:assert/strict'),tr=r=>r,checkText=String,doctorRepairs=new Set(),BASE='',expertMode=false,locale='ru';
 let allow=false,posts=0,probes=0,notice,mode,now=0;Date.now=()=>now;const setTimeout=(fn,ms)=>{now+=ms;fn()};
 const check={id:'backup',name:'Backup',status:'warn',fixable:true,key:'current'},lastDoctor={checks:[check]};
 const askPanel=async()=>allow,toast=(text,ok=true)=>notice={ok,text},runDoctor=async()=>{probes++;return {checks:[{id:'backup',status:mode==='verify'?'warn':'ok'}]}};
 const fetch=async(url,opt)=>{if(opt.method==='POST'){posts++;assert.deepEqual(JSON.parse(opt.body),{id:'backup',confirm:true,key:'current'});return Response.json({status:'pending',id:'@doctor',job_id:'one'},{status:202})}
 return Response.json({id:'@doctor',kind:'doctor',job_id:mode==='stale'?'two':'one',status:'applied',done:true})};const fetchWithTimeout=fetch;
 (async()=>{await doctorFix('backup',{});assert.equal(posts,0);allow=true;for(mode of ['stale','verify','ok']){await doctorFix('backup',{});assert.equal(probes,posts);assert.equal(notice.ok,mode==='ok',mode)}assert.equal(posts,3)})().catch(e=>{console.error(e);process.exit(1)})`)
}
func TestDoctorUnavailableFirewall(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function loadFirewall(", "async function syncFirewall(")+`
 const assert=require('node:assert/strict'),tr=r=>r,BASE='',el={},document={getElementById:id=>el[id]??={innerHTML:'old',textContent:'old'}};
 const fetch=async()=>new Response('<html>PRIVATE</html>',{status:503}),fetchWithTimeout=fetch;
 (async()=>{await loadFirewall();assert.match(el['fw-status'].textContent,/недоступ/i);assert.equal(el['fw-ports'].innerHTML,'');assert.equal(el['fw-sync'].disabled,true)})().catch(e=>{console.error(e);process.exit(1)})`)
}

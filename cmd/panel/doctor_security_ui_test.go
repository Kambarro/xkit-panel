package main

import "testing"

func TestDoctorSecurityRepairUI(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function migrateLegacySSH(", "async function openNodeHub(")+uiFunctionBetween(t, "async function doctorFix(", "async function doctorReport(")+`
 const assert=require('node:assert/strict'),tr=r=>r,BASE='/lab',locale='ru',expertMode=true,doctorRepairs=new Set();
 let allow=false,posts=0,probes=0,notices=[],mode,kind,target,route,reads=0,now=0;
 let lastDoctor={checks:[]};Date.now=()=>now;
 const askPanel=async q=>{assert.match(q,/443\/UDP|Fail2ban/);return allow},toast=(text,ok=true)=>notices.push([text,ok]),runDoctor=()=>probes++;
 const setTimeout=(fn,ms)=>{now+=ms;fn()};
 const fetch=async(url,opt)=>{
 if(opt.method==='POST'){
 posts++;assert.equal(url,BASE+route);assert.deepEqual(JSON.parse(opt.body),{id:target,confirm:true});
 if(mode==='html')return new Response('<html>PRIVATE</html>',{headers:{'Content-Type':'text/html'}});
 if(mode==='html-accepted')return new Response('<html>PRIVATE</html>',{status:202,headers:{'Content-Type':'text/html'}});
 if(mode==='lost')throw Error('timeout');
 return Response.json({status:'pending',id:target,job_id:'op'},{status:202})}
 assert.equal(url,BASE+'/api/nodes/apply-status?id='+encodeURIComponent(target)+'&job_id=op');
 if(mode==='html-status')return new Response('<html>PRIVATE</html>',{headers:{'Content-Type':'text/html'}});
 if(!reads++)return Response.json({id:target,kind,job_id:'op',status:'pending',done:false});
 return Response.json({id:target,kind:mode==='wrong'?'node_site':kind,job_id:mode==='stale'?'other':'op',status:'applied',done:mode!=='early'})};
 const fetchWithTimeout=fetch;
 (async()=>{
 for([target,kind,route] of [['edge','node_ufw','/api/nodes/repair-ufw'],['f2b','master_f2b','/api/doctor/repair-ssh']]){
 const id=target==='edge'?'node-ufw:'+target:'f2b';const c={id,name:'fixture',fixable:true,repairable:true,status:'warn'};lastDoctor.checks=[c];
 allow=false;let before=posts;await doctorFix(id,{});assert.equal(posts,before);
 allow=true;
 for(mode of ['ok','wrong','early','stale','html','lost','html-accepted','html-status']){
 reads=0;notices=[];before=posts;await doctorFix(id,{});assert.equal(posts,before+1);assert.equal(notices.length,1);assert.equal(notices[0][1],mode==='ok',mode);assert.doesNotMatch(notices[0][0],/PRIVATE/);assert.equal(probes,posts);
 }
 }
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

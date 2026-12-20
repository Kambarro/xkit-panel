package main

import "testing"

func TestSyncCamoNodesConfirmationAndWarnings(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "async function syncCamoNodes(", "async function loadFail2ban(")+`
 const assert=require('node:assert/strict');
 const BASE='/test',locale='ru',msg={style:{}},document={getElementById:()=>msg};
 let allow=false,request,response;
 const askPanel=async()=>allow,fetch=async(url,opt)=>{request={url,opt};return response};
 (async()=>{
   await syncCamoNodes();assert.equal(request,undefined);allow=true;
   response=Response.json({ok:true,synced:1,total:1,skipped:1,results:[
     {node:'<ok>',ok:true},{node:'<img>',skipped:true,error:'DNS <svg> & timeout'}]});
   await syncCamoNodes();
   assert.equal(msg.style.color,'var(--warn)');
   assert.match(msg.innerHTML,/✓ &lt;ok&gt;/);assert.match(msg.innerHTML,/⚠[^✗]*&lt;img&gt; — DNS &lt;svg&gt; &amp; timeout/);
   assert.doesNotMatch(msg.innerHTML,/✗|<img|<svg|<ok/);
   assert.equal(request.url,BASE+'/api/camo/sync-nodes');assert.equal(request.opt.method,'POST');
   assert.equal(request.opt.headers['Content-Type'],'application/json');
   assert.deepEqual(JSON.parse(request.opt.body),{confirm:true});
   response=Response.json({ok:false,results:[{node:'<a>',error:'<b>'}]});
   await syncCamoNodes();assert.match(msg.innerHTML,/✗ &lt;a&gt; — &lt;b&gt;/);
   for(const body of ['network <error>',JSON.stringify({error:'network <error>'})]){
     response=new Response(body,{status:502});await syncCamoNodes();
     assert.equal(msg.style.color,'var(--bad)');assert.equal(msg.textContent,'Ошибка: network <error>');
   }
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestLegacySSHConfirmation(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function migrateLegacySSH(", "async function openNodeHub(")+`
 const assert=require('node:assert/strict');
 const BASE='/test',locale='ru',expertMode=true,notes=[],requests=[];
 let allow=false,now=0,id,reply,post;
 const askPanel=async()=>allow,toast=(msg,ok=true)=>notes.push([msg,ok]);
 Date.now=()=>now;
 const setTimeout=(fn,ms)=>{now+=ms;fn()};
 const pollNodeApply=(id,fn)=>fn('applied',{});
 const fetch=async(url,opt)=>{
   requests.push({url,opt});
   if(opt?.method==='POST')return Response.json(post,{status:202});
   if(url===BASE+'/api/nodes')return Response.json([{id,ssh_port:38923}]);
   return Response.json(reply());
 };
 const fetchWithTimeout=fetch;
 const done=()=>({...post,kind:'node_ssh',done:true,status:'applied',ssh_port:38923});
 const pending=()=>({...post,kind:'node_ssh',done:false});
 async function attempt(name,result,accepted={},success=false){
   id=name;reply=result;post={id,job_id:'op-'+id,status:'pending',...accepted};
   const button={disabled:false};notes.length=requests.length=now=0;
   await migrateLegacySSH(id,button);
   assert.equal(requests[0].url,BASE+'/api/nodes/migrate-ssh');
   assert.equal(requests[0].opt.headers['Content-Type'],'application/json');
   assert.deepEqual(JSON.parse(requests[0].opt.body),{id,confirm:true});
   assert.equal(notes.at(-1)?.[1],success,name+': '+JSON.stringify(notes));
   assert.equal(button.disabled,true,name);
   if(success){assert.match(notes.at(-1)[0],/38923/);assert.equal(button.textContent,'SSH: 38923')}
   else {
     assert.doesNotMatch(button.textContent,/38923|случайный порт/);
     await migrateLegacySSH(id,{disabled:false}); // Reopening the node must not resubmit.
   }
   assert.equal(requests.filter(q=>q.opt?.method==='POST').length,1);
   for(const {url,opt} of requests.slice(1)){
     assert.equal(url,BASE+'/api/nodes/apply-status?id='+encodeURIComponent(id)+'&job_id='+encodeURIComponent(post.job_id));
     assert.ok(opt.signal);assert.equal(opt.cache,'no-store');
   }
 }
 (async()=>{
   await migrateLegacySSH('cancel',{disabled:false});assert.equal(requests.length,0);allow=true;
   await attempt('restart',()=>({id,status:'applied'}));
   await attempt('lost',()=>({id,status:'unknown',done:false}));
   await attempt('old-panel',done,{job_id:'old-panel'});assert.equal(requests.length,1);
   await attempt('missing',done,{job_id:null});assert.equal(requests.length,1);
   for(const [name,bad] of Object.entries({wrong:{job_id:'other'},node:{id:'other'},kind:{kind:'mtu'},
     incomplete:{done:false},invalid:{ssh_port:22},missingPort:{ssh_port:null},failed:{status:'error'}})){
     await attempt(name,()=>({...done(),...bad}));
   }
   await attempt('network',()=>{throw Error('offline')});
   await attempt('slow /?',()=>now<250000?pending():done(),{},true);
   await attempt('timeout',pending);assert.ok(now>=250000&&now<=300000);
   await attempt('late',()=>{now+=310000;return done()});
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

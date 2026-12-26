package main

import "testing"

// The update landing page has never been an API acknowledgement. Previous
// installs and nonstandard reverse proxies may still return it with HTTP 200.
func TestProxyErrorMutationReceipts(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function mutationReceipt(", "async function doctorReport(")+
		uiFunctionBetween(t, "async function deleteNodeUI(", "const checkLabels=")+
		uiFunctionBetween(t, "async function saveClientSquad(", "async function loadSquads(")+
		uiFunctionBetween(t, "async function saveClientProtocols(", "async function loadClientMTU(")+`
 const assert=require('node:assert/strict'),tr=r=>r,locale='ru',BASE='/p';
 const msg={style:{},value:'g'},document={querySelectorAll:()=>[],getElementById:()=>msg};
 let reply,count=0,success=0,changed=0,error='';
 const askPanel=async()=>true,show=()=>changed++,closeModal=()=>{},loadClientProtocols=()=>changed++;
 const readClientSettings=()=>[];
 const toast=(s,ok=true)=>{if(ok)success++;else error=s};
 const fetch=async(url,opt)=>{assert.equal(opt.method,'POST');count++;return reply};
 (async()=>{
 for(const fn of [deleteNodeUI,saveClientSquad,resetClientProtocols,saveClientProtocols]){
  for(const [response,want] of [
   [new Response('<html>PRIVATE</html>',{headers:{'Content-Type':'text/html'}}),/HTML.*API/],
   [new Response('incomplete rollback',{status:502}),/incomplete rollback/],
   [Response.json({ok:false,error:'not applied'}),/not applied/],
   [Response.json({ok:true},{status:504}),/504/],
   [Response.json({ok:true}),null]]){
    reply=response;error=msg.textContent='';success=count=changed=0;const receipt=await fn('a','fixture');
    // The card consumes the receipt in its own per-field status; no extra toast.
    if(fn!==deleteNodeUI){
      assert.equal(success,0);assert.equal(error,'');assert.equal(receipt.ok,!want,fn.name);
      error=receipt.error;success=Number(receipt.ok);
    }
    assert.equal(count,1);assert.equal(success,want?0:1,fn.name);assert.equal(changed,success);
    if(want){assert.match(error||msg.textContent,want);assert.doesNotMatch(error||msg.textContent,/PRIVATE/)}
   }
  }
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestProxyErrorsDuringPanelRestart(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function installPanelUpdate(", "async function runDoctor(")+`
 const assert=require('node:assert/strict'),BASE='/p',progress={style:{}},document={getElementById:()=>progress};
 let reloads=0,posts=0,detail='',responses;
 const setTimeout=f=>f(),location={reload:()=>reloads++},panelUpdateShowError=e=>detail=e;
 const fetch=async(url,opt)=>{if(opt?.method==='POST')posts++;assert.ok(responses.length);return responses.shift()};
 (async()=>{
 for(const status of ['rolled_back','applied']){
  reloads=posts=0;detail='';const ids={job_id:'j',version:'1.2.3',commit:'abc',channel:'dev'};
  responses=[Response.json({...ids,ok:true}),new Response('old HTML stub'),Response.json({error:'offline'},{status:502}),Response.json({error:'timeout'},{status:504}),Response.json({...ids,job_id:'old',status:'applied'}),Response.json({...ids,status,rollback_reason:'restored'})];
  if(status==='applied')responses.push(Response.json({...ids,panel:'ok'}));
  await installPanelUpdate(ids.version,true);assert.equal(responses.length,0);assert.equal(posts,1);assert.equal(reloads,status==='applied'?1:0);
  if(!reloads)assert.match(detail,/restored/);
 }
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

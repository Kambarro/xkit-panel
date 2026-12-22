package main

import "testing"

func TestNodeHubMaintenanceReceipts(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "async function nodeVersions(", "async function loadNodeMTU(")+`
 const assert=require('node:assert/strict'),BASE='/lab',locale='ru',tr=(a,b)=>a;
 const body={isConnected:true,innerHTML:'',dataset:{}},document={getElementById:()=>body};
 let reply,closed=0,writes=0,accepted=0;
 const toast=(m,ok=true)=>{if(ok)accepted++},askPanel=async()=>true,closeModal=()=>closed++;
 const versions={id:'n',xray_beta:['<unsafe>'],xray_available:['v1'],agent_current:'',agent_master:''};
 async function fetch(url,opts){if(opts.method==='POST'){writes++;return reply}return Response.json(versions)}
 (async()=>{
  await nodeVersions('n');assert.doesNotMatch(body.innerHTML,/актуален|<unsafe>/);
  for(const send of [()=>nodeUpdate('n','agent',''),()=>nodeReboot('n','Node')]){
   for(reply of [new Response('<html>PRIVATE</html>'),Response.json({ok:false}),Response.json({ok:true,id:'other',rebooting:true,component:'nginx'})]){
    await send();assert.equal(accepted,0);assert.equal(closed,0);
   }
  }
  assert.equal(writes,6);reply=Response.json({ok:true,component:'agent'});await nodeUpdate('n','agent','');assert.equal(accepted,1);
  reply=Response.json({ok:true,id:'n',rebooting:true});await nodeReboot('n','Node');assert.equal(accepted,2);assert.equal(closed,1);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

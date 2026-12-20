package main

import "testing"

func TestSiteMigrationConfirmation(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function migrateLegacySSH(", "async function openNodeHub(")+`
 const assert=require('node:assert/strict'),BASE='/lab',locale='ru',expertMode=true,sshMigrationsTest=[];
 let allow=false,posts=0,mode,now=0,note;
 Date.now=()=>now;const setTimeout=(fn,ms)=>{now+=ms;fn()};const askPanel=async text=>{assert.match(text,/Xray/);return allow};
 const toast=(s,ok=true)=>note=ok;
 const fetch=async(url,opt)=>{
 if(opt.method==='POST'){posts++;assert.equal(url,BASE+'/api/nodes/migrate-site');assert.deepEqual(JSON.parse(opt.body),{id:mode,confirm:true});return Response.json({status:'pending',id:mode,job_id:'j'},{status:202})}
 assert.ok(url.endsWith('&job_id=j'));return Response.json({id:mode,kind:'node_site',job_id:mode==='lost'?'different':'j',status:'applied',done:true})};
 (async()=>{await migrateNodeSite('one',{});assert.equal(posts,0);allow=true;for(mode of ['lost','ok']){await migrateNodeSite(mode,{});assert.equal(note,mode==='ok')};assert.equal(posts,2)})().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestSiteMigrationRejectedBeforeStart(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function migrateLegacySSH(", "async function openNodeHub(")+`
const assert=require('node:assert/strict'),BASE='/lab',locale='ru',expertMode=true,askPanel=async()=>true;
let posts=0, status=409;
const toast=()=>{},fetch=async(_,opt)=>{assert.equal(opt.method,'POST');posts++;return new Response('busy',{status})};
(async()=>{
 const b={textContent:'Подключить'};
 await migrateNodeSite('one',b);
 assert.equal(b.disabled,false);assert.equal(b.textContent,'Подключить');assert.equal(posts,1);
 status=502;await migrateNodeSite('one',b);assert.equal(posts,2);assert.equal(b.disabled,true);
 await migrateNodeSite('one',{});assert.equal(posts,2);
})().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestFirewallReceipt(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function mutationReceipt(", "async function doctorReport(")+uiFunctionBetween(t, "async function syncFirewall(", "async function openXrayVersions(")+`
 const assert=require('node:assert/strict'),tr=r=>r,BASE='/lab',locale='ru',msg={style:{}},document={getElementById:()=>msg};
 let calls=0,loads=0,reply; const fetch=async()=>{calls++;return reply},loadFirewall=()=>loads++;
 (async()=>{for(const r of [new Response('<html>old</html>',{headers:{'Content-Type':'text/html'}}),Response.json({ok:false,error:'UFW inactive'}),Response.json({ok:false,error:'sync failed'},{status:502})]){
 reply=r;await syncFirewall();assert.equal(msg.style.color,'var(--bad)');assert.equal(loads,0);assert.doesNotMatch(msg.textContent,/html>|Unexpected|применены/)}
 reply=Response.json({ok:true});await syncFirewall();assert.equal(calls,4);assert.equal(loads,1);assert.equal(msg.style.color,'var(--ok)');})().catch(e=>{console.error(e);process.exit(1)});`)
}

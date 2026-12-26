package main

import "testing"

func TestTransportPlanValidation(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function transportPort(", "function editTransport(")+`
 const assert=require('node:assert/strict'),BASE='/lab',id='n/?',transport='ws-tls',port=9443;
 const good={id,transport,port,original_port:443,revision:'r',applicable:true,conflict:false,shared_443:false};
 let response,request;const fetch=async(url,o)=>{request=[url,o];return response};
 (async()=>{
 for(const bad of [{id:'other'},{transport:'awg'},{port:443},{port:0},{port:'9443'},{revision:''},{revision:1},
   {original_port:undefined},{original_port:'443'},{original_port:0},{original_port:65536},
   {applicable:'yes'},{shared_443:true},{conflict:1},{error:'PRIVATE'},{ok:false}]){
   response=Response.json({...good,...bad});assert.equal(await transportPlan(id,transport,port),null,JSON.stringify(bad));
 }
 for(response of [new Response('PRIVATE'),Response.json(good,{status:202}),new Response(JSON.stringify(good),{headers:{'Content-Type':'text/html'}})]){
   assert.equal(await transportPlan(id,transport,port),null);
 }
 response=Response.json(good);assert.deepEqual(await transportPlan(id,transport,port),good);
 assert.equal(request[0],'/lab/api/nodes/transport/plan?id=n%2F%3F&transport=ws-tls&port=9443');
 assert.equal(request[1].cache,'no-store');assert(request[1].signal);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestTransportHistoryRTT(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+uiFunctionBetween(t, "function smoothPath(", "function dashDrawChart(")+uiFunctionBetween(t, "function metricPath(", "function renderRentals(")+uiFunctionBetween(t, "async function renderNodeQuality(", "async function loadFirewall(")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',tr=(a,b)=>b,body={},document={getElementById:()=>body};
 const graph=[{ok:true,latency_ms:10},{ok:false,latency_ms:9999},{ok:true,latency_ms:0},{ok:true,latency_ms:8}];
 const fetch=async()=>Response.json({graph,samples:graph.length});
 renderNodeQuality('24h','n').then(()=>{
   assert.doesNotMatch(body.innerHTML,/0 мс|0 ms/);
   const path=body.innerHTML.match(/<path [^>]* d="([^"]*)"/)[1];assert.equal(path.match(/M/g).length,2);assert.doesNotMatch(path,/C/);
 }).catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeSSHAndVPN(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+uiFunctionBetween(t, "function renderDashNodes(", "function updateActivityCount(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>locale==='en'?en:ru,window={},now=1750000000;
 let locale='ru';Date.now=()=>now*1000;
 const dash={querySelectorAll:()=>[]},document={getElementById:k=>k==='dash-nodes'?dash:null},providerBudget=()=>'',nodeSettingsButton=()=>'';
 const n={id:'a',enabled:true,health:'down',ssh_status:'available',ssh_checked_at:now-3599,probe_recovery:2,probe_skip:'path_changed'};
 const text=x=>nodeStatusBadge(x).replace(/<[^>]*>/g,' ');
 for(locale of ['ru','en']){
   const en=locale==='en',status=text(n);
   assert.match(status,en?/Server \(SSH\):\s*Available/:/Сервер \(SSH\):\s*Доступен/);
   assert.match(status,en?/VPN:\s*Unavailable.*2\/3.*route changed/:/VPN:\s*Недоступен.*2\/3.*маршрут изменился/);
   assert(status.includes(new Date(n.ssh_checked_at*1000).toLocaleString(en?'en-US':'ru-RU')));
   renderDashNodes([n]);assert(dash.innerHTML.includes(nodeStatusBadge(n)));
   const inverse=text({...n,health:'alive',ssh_status:'unavailable'});
   assert.match(inverse,en?/Server \(SSH\):\s*Unavailable/:/Сервер \(SSH\):\s*Недоступен/);
   assert.match(inverse,en?/VPN:\s*Available/:/VPN:\s*Доступен/);
   for(const bad of [{ssh_status:'unknown'},{ssh_status:'<img>'},{ssh_status:['available']},{ssh_status:undefined},
     ...[undefined,null,now+1,now-3600,now-3601,now-0.1,now*1000,String(now)].map(ssh_checked_at=>({ssh_checked_at}))]){
     const x=text({...n,...bad});assert.match(x,en?/Server \(SSH\):\s*Unknown/:/Сервер \(SSH\):\s*Неизвестно/);
     assert.doesNotMatch(x,/Invalid Date|undefined|NaN/);
   }
   const disabled=text({...n,enabled:false});assert.match(disabled,en?/Node disabled/:/Нода отключена/);
   assert.match(disabled,en?/Server \(SSH\):\s*Available/:/Сервер \(SSH\):\s*Доступен/);
   assert.doesNotMatch(disabled,/Unavailable|Недоступен|2\/3/);
   for(const enabled of [false,true]){
     const setup=text({...n,health:'provisioning',enabled});assert.match(setup,en?/Installing/:/Установка/);
     assert.doesNotMatch(setup,/VPN|Disabled|отключена|2\/3/i);
   }
 }
`)
}

func TestNodeProbeStatus(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>english?en:ru;
 let english;const n={enabled:true,health:'down',probe_skip:'path_changed',probe_recovery:0};
 for(const englishMode of [false,true]){
   english=englishMode;
   for(const probe_recovery of [0,1,2]){
     const text=nodeStatusBadge({...n,probe_recovery});
     assert.match(text,english?/Unavailable.*Recovery/s:/Недоступен.*Восстановление/s);
     assert(text.includes(probe_recovery+'/3'));
   }
   const reasons=new Set();
   for(const probe_skip of ['rules_busy','path_busy','path_changed','checking_unavailable','cancelled','session_stalled']){
     const text=nodeStatusBadge({...n,health:'alive',probe_skip});
     assert.match(text,english?/Check skipped: /:/Проверка пропущена: /);
     assert(!text.includes(': '+probe_skip+'<'));assert(!text.includes('/3'));reasons.add(text);
   }
   assert.equal(reasons.size,6);
   const disabled=nodeStatusBadge({...n,enabled:false});
   assert.match(disabled,english?/Node disabled/:/Нода отключена/);
   assert.doesNotMatch(disabled,/пропущена|skipped|\/3/i);
   assert.doesNotMatch(nodeStatusBadge({...n,probe_skip:'<img>',probe_recovery:3}),/img|\/3/);
   assert.doesNotMatch(nodeStatusBadge({enabled:true,health:'down'}),/\/3/);
 }
`)
}

func TestTransportHealth(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+uiFunctionBetween(t, "function renderDashNodes(", "function updateActivityCount(")+uiFunctionBetween(t, "async function loadNodeFacts(", "function bindNodeSettings(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>en,BASE='',providerBudget=()=>'',nodeSettingsButton=()=>'';
 const dash={querySelectorAll:()=>[]},latency={isConnected:true},online={isConnected:true};
 const document={getElementById:k=>({'dash-nodes':dash,'node-latency':latency,'node-online':online}[k])};
 let n;const fetch=async()=>Response.json({nodes:[n]});
 (async()=>{
 for(const health of ['degraded','down','unknown','alive'])for(const latency_ms of [9000,0,0.2,15]){
   n={id:'n',enabled:true,health,latency_ms};latency.textContent='—';
   renderDashNodes([n]);await loadNodeFacts(n.id);
   const expected=health==='alive'&&latency_ms>0?(latency_ms<1?'<1':String(latency_ms))+' ms':'—';
   assert.equal(latency.textContent,expected,health);
   assert(dash.innerHTML.includes('<b>'+escHtml(expected)+'</b>'));
   if(expected==='—')assert.doesNotMatch(dash.innerHTML,/\d+ ms/);
   if(health==='degraded')assert.match(nodeStatusBadge(n),/text-warn.*confirm/i);
 }
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestTransportReceipts(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function confirmedApplyResult(", "async function openNodeHub(")+uiFunctionBetween(t, "async function changeTransport(", "function pathModeOptions(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>en,BASE='/lab',expertMode=true;
 const id='n/?',transport='tcp-reality',job_id='j/?',port=443,kind='transport';
 const ack={id,job_id,kind,status:'pending'},done={...ack,done:true,status:'applied',transport,port};
 const accepted=(body=ack)=>Response.json(body,{status:202});
 const path={allowProtocol:true},button={},box={expire(){this.selection=null}},msg={},page={isConnected:true};
 const document={getElementById:k=>({'nt-plan':box,'ns-protocol':button,'node-path':path,'node-page':page,'nt-msg':msg}[k])};
 const confirmNodeAction=async(p,q)=>{assert.match(q,/443 → 443.*HTTPS.*REALITY/);return true};
 const syncPathProtocol=()=>{},closeModal=()=>{},loadScreen=()=>{};
 let last,reads,posts,queue,now=0;Date.now=()=>now;
 const toast=(msg,ok=true)=>last={msg,ok},setTimeout=(f,delay)=>{now+=delay;f()};
 async function fetch(url,o){
   if(o.method==='POST')posts.push([url,JSON.parse(o.body)]);else reads.push([url,o.cache]);
   const next=queue.shift();if(!next)throw TypeError('PRIVATE');return next instanceof Response?next:Response.json(next);
 }
 async function attempt(success,...replies){
   queue=replies;posts=[];reads=[];last=null;button.disabled=false;
   box.selection={id,transport,port,original:443,shared_443:true,revision:'r'};
   await Promise.all([changeTransport(id,transport),changeTransport(id,transport)]);
   assert.deepEqual(posts,[['/lab/api/nodes/transport',{id,transport,port,shared_443:true,revision:'r',confirm:true}]]);
   assert.equal(last?.ok,success,JSON.stringify(last));assert.doesNotMatch(last.msg,/PRIVATE/);
   if(!success)assert(!box.selection,'failed jobs must not reuse a stale revision');
   for(const read of reads)assert.deepEqual(read,['/lab/api/nodes/apply-status?id=n%2F%3F&job_id=j%2F%3F','no-store']);
 }
 (async()=>{
 for(const bad of [{kind:'mtu'},{kind:undefined},{job_id:id},{job_id:'  '},{id:'z'},{done:true},{error:'PRIVATE'},{ok:false},{status:'applied'}]){
   await attempt(false,accepted({...ack,...bad}),done);assert.equal(reads.length,0);
 }
 for(const first of [null,Response.json(ack),new Response('PRIVATE',{status:202}),new Response(JSON.stringify(ack),{status:202,headers:{'Content-Type':'text/html'}})]){
   await attempt(false,first,done);assert.equal(reads.length,0);
 }
 for(const bad of [{done:undefined},{done:false},{id:'other'},{kind:'mtu'},{job_id:'other'},{ok:false},{error:'PRIVATE'},{status:'unknown'},{transport:'ws-tls'},{port:'443'},{port:8443}])await attempt(false,accepted(),{...done,...bad});
 for(const bad of [new Response('PRIVATE'),Response.json(done,{status:202}),new Response(JSON.stringify(done),{headers:{'Content-Type':'text/html'}})])await attempt(false,accepted(),bad);
 await attempt(true,accepted(),null,{...ack,done:false},done);assert.equal(reads.length,3);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

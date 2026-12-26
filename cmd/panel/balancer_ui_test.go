package main

import (
	"strings"
	"testing"
)

func TestBalancerMenu(t *testing.T) {
	// Tailwind flex otherwise makes both hidden navigation items visible.
	if !strings.Contains(expertHTML(t), `[data-screen="bal"][hidden],#bal-ip-window[hidden]{display:none!important}`) {
		t.Fatal("solo navigation and disabled IP monitoring must stay hidden")
	}

	runUIJavaScript(t, uiFunctionBetween(t, "function assignedNodeLink(", "document.getElementById('bal').addEventListener(")+`
 const assert=require('node:assert/strict'),BASE='',items=[{},{}];
 let route={mode:'',effective:'solo',has_nodes:false},nodes=null,visible='dash',delay;
 const document={querySelectorAll:s=>s==='[data-screen="bal"]'?items:[],querySelector:()=>({id:visible})},show=id=>visible=id;
 async function fetch(url){
   if(url==='/api/routing/mode')return delay?new Promise(r=>delay=r):Response.json(route);
   return nodes==='error'?new Response('',{status:500}):Response.json({nodes});
 }
 (async()=>{
   assert.equal(typeof refreshBalancerMenu,'function','missing balancer visibility check');
   async function menu(hidden,source='dashboard'){
     await refreshBalancerMenu(source);assert.deepEqual(items.map(i=>i.hidden),[hidden,hidden]);
   }
   await menu(true);
   nodes=[{enabled:false,health:'down'}];await menu(false,'nodes/quality/all?period=24h');
   nodes[0].enabled=true;route={mode:'',effective:'ru-direct',has_nodes:true};await menu(false);
   route={mode:'solo',effective:'solo',has_nodes:true};visible='bal';await menu(true);assert.equal(visible,'dash');
   nodes='error';await menu(false);nodes=[];route={};await menu(false);
   route={mode:'solo',effective:'solo',has_nodes:false,error:'read failed'};await menu(false);
   route={mode:'',effective:'solo',has_nodes:false};await menu(true);
   delay=true;const old=refreshBalancerMenu('dashboard'),resume=delay;delay=false;
   nodes=[{enabled:true}];route={mode:'',effective:'ru-direct',has_nodes:true};await menu(false);
   resume(Response.json({mode:'solo',effective:'solo',has_nodes:false}));await old;assert.ok(items.every(i=>!i.hidden));
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestBalancerAssignments(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+"\n"+uiFunctionBetween(t, "function assignedNodeLink(", "let balMenuRevision=")+uiFunctionBetween(t, "function nodeHealthLabel(", "function latencyLabel(")+uiFunctionBetween(t, "async function loadScreen(", "window.__provisionWatch=")+`
 const assert=require('node:assert/strict'),noop=()=>{},flag=()=>'',displayEmail=v=>v,checkText=v=>v,applyExpert=noop,setPlacement=noop,loadBalancerSettings=noop,refreshBalancerMenu=noop;
 let locale='ru',tr=(ru,en)=>locale==='en'?en:ru;
 const ids={},document={getElementById:id=>ids[id]??={value:''}};
 const d={countries:[{country:'DE',alive:0,total:2,nodes:[
   {name:'<one>',id:'n',clients:23,online_clients:12,load:120,health:'down'},
   {name:'two',id:'m',clients:1,online_clients:null,load:null}]}],
   assignments:[{email:'a<1>',node:'n',node_name:'<one>',country:'NL',node_country:'DE',status:'failover'},
   {email:'Bob',node:'m',country:'any',node_country:'DE',status:'sticky',enabled:true},
   {email:'Paused',node:'m',country:'any',node_country:'DE',status:'sticky',enabled:false}]};
 let readPlacement=async()=>d;
 (async()=>{
   await loadScreen('bal');const groups=ids['country-groups'].innerHTML;
   assert.match(groups,/VPN: Недоступен/);assert.match(groups,/23/);assert.match(groups,/12/);assert.match(groups,/120%/);assert.doesNotMatch(groups,/<one>|null%|0 онлайн/);
   for(const id of ['assign-cards','assign-table']){
     assert.match(ids[id].innerHTML,/Резерв/);assert.match(ids[id].innerHTML,/Привязка/);assert.doesNotMatch(ids[id].innerHTML,/<1>/);
   }
   ids['assign-search'].value='Paused';filterAssignments();
   for(const id of ['assign-cards','assign-table']){
     assert.match(ids[id].innerHTML,/Отключён/);assert.doesNotMatch(ids[id].innerHTML,/moveAssignment|Привязка|text-ok/);
   }
   for(const term of ['  ONE ','NL','резерв']){
     ids['assign-search'].value=term;filterAssignments();
     for(const id of ['assign-cards','assign-table']){assert.match(ids[id].innerHTML,/Резерв/);assert.doesNotMatch(ids[id].innerHTML,/Bob/)}
   }
   locale='en';ids['assign-search'].value='boB';await loadScreen('bal-nodes');
   assert.match(ids['assign-cards'].innerHTML,/Bob/);assert.doesNotMatch(ids['assign-table'].innerHTML,/&lt;one&gt;/);
   for(const id of ['assign-cards','assign-table'])assert.match(ids[id].innerHTML,/moveAssignment/);
   readPlacement=async()=>{throw Error()};await loadScreen('bal');assert.match(ids['country-groups'].textContent,/unavailable/i);
   assert.doesNotMatch(ids['assign-cards'].innerHTML,/Bob/);
   readPlacement=async()=>({ok:false,error:'read failed'});await loadScreen('bal');assert.match(ids['assign-cards'].innerHTML,/unavailable/i);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestClientAutosaveIPLimit(t *testing.T) {
	clientAutosaveJS(t, `
 assert.ok(!fields['ip-lim']);closeModal();
 const client=read['/api/clients'][0];client.ip_limit=3;client.ip_control=false;
 await openClientSettings('alex');assert.ok(!fields['ip-lim']);closeModal();
 client.ip_control=true;await openClientSettings('alex');
 const ip=fields['ip-lim'],hwid=fields['hwid-lim'],status=fields['ip-lim-status'];
 assert.ok(ip,'IP limit missing with monitoring on');assert.equal(ip.value,'3');
 edit(hwid,'7');edit(ip,'-1');ip.blur();await tick();assert.equal(posts.length,0);assert.equal(status.dataset.state,'error');
 edit(ip,'4');ip.onkeydown({key:'Enter',preventDefault(){}});ip.blur();await tick();
 assert.equal(posts.length,1);assert.equal(posts[0].url,'/api/clients/ip-limit');assert.deepEqual(posts[0].body,{email:'alex',limit:4});
 for(const receipt of [{ok:true,email:'other',ip_limit:4},{ok:true,ip_limit:4},{ok:true,email:'alex',hwid_limit:4}]){
   await reply(receipt);assert.equal(status.dataset.state,'error');assert.equal(ip.value,'4');assert.equal(hwid.value,'7');
   const n=posts.length;ip.blur();await tick();assert.equal(posts.length,n);fields['ip-lim-retry'].onclick();await tick();
 }
 edit(ip,'0');await reply({ok:true,email:'alex',ip_limit:4});assert.notEqual(status.dataset.state,'saved');ip.blur();await tick();
 assert.deepEqual(posts.at(-1).body,{email:'alex',limit:0});await reply({ok:true,email:'alex',ip_limit:0});
 assert.equal(status.textContent,'✓');assert.equal(hwid.value,'7');assert.deepEqual(notices,[]);
 `)
}

func TestClientIPLostResponse(t *testing.T) {
	clientAutosaveJS(t, `
 closeModal();const client=read['/api/clients'][0];Object.assign(client,{ip_control:true,ip_limit:3});
 await openClientSettings('alex');const ip=fields['ip-lim'];
 edit(ip,'4');ip.blur();await tick();client.ip_limit=4;
 posts.at(-1).resolve(Promise.reject(Error('offline')));await tick();
 assert.equal(fields['ip-lim-status'].dataset.state,'saved','read back the exact client and limit');
 edit(ip,'6');ip.blur();await tick();posts.at(-1).resolve(Promise.reject(Error('offline')));await tick();
 assert.equal(fields['ip-lim-status'].dataset.state,'error');assert.equal(ip.value,'6');assert.equal(posts.length,2);
 `)
}

func TestClientIPTruncatedReceipt(t *testing.T) {
	clientAutosaveJS(t, `
 closeModal();const client=read['/api/clients'][0];Object.assign(client,{ip_control:true,ip_limit:3});
 await openClientSettings('alex');const ip=fields['ip-lim'];let reads=0;
 const request=fetch;fetch=(url,o)=>{if(url==='/api/clients')reads++;return request(url,o)};
 const broken=()=>new Response('{"ok":',{headers:{'Content-Type':'application/json'}});
 for(const [response,limit,saved,count] of [[broken(),4,true,1],[broken(),4,false,2],[Response.json({ok:false}),6,false,2],[Response.json({ok:false},{status:400}),7,false,2]]){
   const n=posts.length;edit(ip,String(4+n));ip.blur();await tick();client.ip_limit=limit;
   await reply(response);assert.equal(reads,count);assert.equal(posts.length,n+1);
   assert.equal(fields['ip-lim-status'].dataset.state,saved?'saved':'error');
 }
 `)
}

func TestBalancerDashboardOverCapacity(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+"\n"+uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+uiFunctionBetween(t, "function renderDashNodes(", "function updateActivityCount(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>en,box={querySelectorAll:()=>[]},document={getElementById:id=>id==='dash-nodes'?box:null};
 const nodeSettingsButton=()=>'',providerBudget=()=>'';
 const n={id:'n',online_clients:12,capacity:10,load:120};renderDashNodes([n]);
 assert.match(box.innerHTML,/12 of 10[^<]*120%/);assert.match(box.innerHTML,/width:100%/);
 renderDashNodes([{...n,clients_na:true}]);assert.doesNotMatch(box.innerHTML,/120%|12 of 10/);
 `)
}

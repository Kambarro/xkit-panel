package main

import "testing"

func runNodeMTU(t *testing.T, body string) {
	t.Helper()
	runUIJavaScript(t, uiHintJS(t) + uiEscapingFunction(t)+
		uiFunctionBetween(t, "async function confirmedApplyResult(", "async function loadNodeFacts(")+
		uiFunctionBetween(t, "async function loadNodeMTU(", "async function changeTransport(")+
		uiFunctionBetween(t, "const surveyLabels=", "async function openNodeSurvey(")+
		uiFunctionBetween(t, "async function openNodeTunnelEdit(", "async function saveNodeTunnel(")+
		uiFunctionBetween(t, "async function loadNodeAWG(", "async function stopNodeAWG(")+`
 const assert=require('node:assert/strict'),BASE='/lab',id='n/?',screenVisit=0,sshMigrations=new Set();
 const stub=()=>'',nodeTunnelLabel=stub,nodeStatusBadge=stub,flag=stub,nodeRentText=stub,rentEditor=stub,nodeTunnelOptions=stub,actionTile=stub;
 const bindRent=stub,bindNodeSettings=stub,loadCountries=stub,loadNodeFacts=stub,setTimeout=f=>f(),tick=()=>new Promise(setImmediate);
 let locale='ru',expertMode=true,html,e={},node,summary,defaults={node:1250},route={mode:'legacy',active:'legacy',running:false};
 const tr=(ru,en)=>locale==='en'?en:ru,posts=[],gets=[],questions=[];
 let answer=false,respond=()=>{throw Error('unexpected request')};
 function askPanel(q){questions.push(q);return answer}
 function element(tag){return {tag,isConnected:true,hidden:false,disabled:false,open:false,style:{},value:'',placeholder:'',textContent:'',
   before(x){this.previous=x},append(...children){for(const x of children)x.parentElement=this;this.children=children}}}
 const document={querySelector:()=>null,getElementById:k=>e[k],createElement:element,querySelectorAll:()=>[e['ns-protocol']]};
 function modal(markup){
   for(const el of Object.values(e))el.isConnected=false;
   html=markup;e={};
   for(const [,tag,attrs,k] of markup.matchAll(/<(\w+)\b([^>]*?\bid="([^"]+)"[^>]*)>/g)){
     e[k]={...element(tag),placeholder:attrs.match(/placeholder="([^"]*)"/)?.[1],hidden:/\bhidden\b/.test(attrs),disabled:/\bdisabled\b/.test(attrs),attrs};
   }
   if(e['path-mode'])e['path-mode'].options=[];
 }
 const reply=async d=>{const x=await d;if(!x)throw Error('offline');return x instanceof Response?x:Response.json(x)};
 async function fetch(url,o={}){
   if(o.method==='POST'){posts.push([url,JSON.parse(o.body)]);return respond(url,o)}
   gets.push(url);
   if(url===BASE+'/api/nodes')return Response.json([{id:'other',mtu:1201},node]);
   if(url===BASE+'/api/nodes/awg-cascade?summary=1&id=n%2F%3F')return reply(summary);
   if(url===BASE+'/api/nodes/path?id=n%2F%3F')return reply(route);
   if(url===BASE+'/api/mtu')return reply(defaults);
   if(url===BASE+'/api/nodes/tunnel?id=n%2F%3F')return Response.json({transport:node.xray_tunnel});
   return respond(url,o);
 }
 async function open(type, runtime={id,running:false},extra={}){
   node={id,tunnel:type,xray_tunnel:type,mtu:1300,...extra};summary=runtime;
   await openNodeHub(id);await tick();return e['nt-mtu-block'];
 }
 function typeMTU(v){const input=e['nt-mtu'];input.value=v;input.oninput?.()}
 (async()=>{`+body+`})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestNodeMTURuntime(t *testing.T) {
	runNodeMTU(t, `
   const live={id,running:true};
   expertMode=false;await open('tcp',live);assert.deepEqual(gets,[BASE+'/api/nodes']);
   expertMode=true;
   for(const type of ['hy2','hysteria2','unknown','','awg','constructor']){
     assert.equal((await open(type))?.hidden,true,'MTU must be hidden for '+type);
     await openNodeTunnelEdit(id,'N');assert.doesNotMatch(html,/MTU/i);
   }
   for(const bad of [null,{id},{id,running:1},{id:'other',running:true},{id,running:false,error:'failed'},Response.json(live,{status:500}),
      Response.json(live,{status:202}),new Response(JSON.stringify(live),{headers:{'Content-Type':'text/html'}})]){
     assert((await open('tcp',bad,{awg_cascade:true,tunnel:'awg'})).hidden);
     await probeNodeMTU(id);await saveNodeMTU(id);
   }
   assert(!gets.includes(BASE+'/api/mtu'));
   const awg=await open('hy2',live);assert(!awg.hidden);assert(!awg.parentElement);
   assert(e['nt-mtu-mss'].hidden);assert.match(html,/Подобрать/);assert.match(html,/ping.*не через.*туннель/i);
   for(const type of ['tcp-reality','tcp','reality','xhttp-reality','xhttp','ws-tls','ws','grpc-tls','grpc']){
     const stale=await open(type,{id,running:false},{awg_cascade:true,tunnel:'awg'});
     assert(stale.hidden,'saved AWG without runtime is not TCP');
     const block=await open(type,{id,running:false});
     assert(!block.hidden);const more=block.parentElement;
     assert.equal(more.tag,'details');assert(!more.open);assert.equal(more.children[0].textContent,'Дополнительно');
     assert(!e['nt-mtu-mss'].hidden);assert.match(html,/MSS/);
     e['ns-tunnel'].value='awg';e['ns-tunnel'].onchange?.();assert(!block.hidden&&!more.open);
   }
   locale='en';assert.equal((await open('tcp')).parentElement.children[0].textContent,'Advanced');
   assert.match(html,/ping.*not through.*tunnel/i);
   assert.deepEqual(posts,[]);assert.deepEqual(questions,[]);
 `)
}

func TestNodeMTUUIUsesPersistedValue(t *testing.T) {
	runNodeMTU(t, `
   let release;defaults=new Promise(r=>release=r);
   await open('tcp');assert.equal(+e['nt-mtu'].value,1300);
   typeMTU('1391');release({node:1234});await tick();assert.equal(e['nt-mtu'].value,'1391');assert.equal(+e['nt-mtu'].placeholder,1234);
   defaults={};await open('tcp');assert.equal(+e['nt-mtu'].placeholder,1280);
   let done;await open('tcp',new Promise(r=>done=r));
   await open('hy2');done({id,running:true});await tick();assert(e['nt-mtu-block'].hidden);
   defaults=new Promise(r=>release=r);await open('tcp');defaults={node:1270};await open('ws');
   typeMTU('1111');release({node:1180});await tick();assert.equal(+e['nt-mtu'].placeholder,1270);assert.equal(e['nt-mtu'].value,'1111');
   assert.deepEqual(posts,[]);
 `)
}

func TestNodeMTUProbe(t *testing.T) {
	runNodeMTU(t, `
   const good={ok:true,id,transport:'awg',probe_id:'ref',path_mtu:1420,recommended:1340,min:1000,max:1420};
   for(const [type,transport] of Object.entries({tcp:'tcp-reality',reality:'tcp-reality',ws:'ws-tls',grpc:'grpc-tls',xhttp:'xhttp-reality',hy2:'awg'})){
     await open(type,{id,running:type==='hy2'});e['ns-tunnel'].value='hysteria2';
     assert(!e['nt-mtu-probe'].disabled);respond=()=>Response.json({...good,transport});
     await probeNodeMTU(id);assert.deepEqual(posts.pop(),[BASE+'/api/nodes/mtu-probe',{id,transport}]);
     assert.equal(+e['nt-mtu'].value,1340);assert.match(e['nt-mtu-msg'].textContent,/1420.*1340/);
   }
   for(const bad of [{probe_id:''},{probe_id:null},{ok:false},{error:'PRIVATE'},{id:'other'},{transport:'tcp-reality'},{min:999},{max:1500},
       {recommended:999},{recommended:1421},{recommended:1111.2},{recommended:'1200'},{path_mtu:null},{path_mtu:1200},
       new Response('PRIVATE'),Response.json(good,{status:202}),Response.json(good,{status:500}),null]){
     await open('hy2',{id,running:true});respond=()=>reply(!bad||bad instanceof Response?bad:{...good,...bad});
     await probeNodeMTU(id);assert.equal(+e['nt-mtu'].value,1300);
     assert.equal(e['nt-mtu-msg'].style.color,'var(--bad)');assert.doesNotMatch(e['nt-mtu-msg'].textContent,/PRIVATE/);
     assert(!e['nt-mtu-probe'].disabled);
   }
   posts.length=0;let release;respond=()=>new Promise(r=>release=r);
   const pending=probeNodeMTU(id);assert(e['nt-mtu-probe'].disabled&&e['nt-mtu-apply'].disabled);
   await probeNodeMTU(id);await saveNodeMTU(id);assert.equal(posts.length,1);
   typeMTU('1299');release(Response.json(good));await pending;
   assert.equal(e['nt-mtu'].value,'1299');assert.match(e['nt-mtu-msg'].textContent,/1340/);
   const retry=probeNodeMTU(id);release(Response.json(good));await retry;
   assert.equal(+e['nt-mtu'].value,1340,'an explicit new estimate replaces earlier input');
   const late=probeNodeMTU(id);await open('tcp');typeMTU('1200');release(Response.json(good));await late;
   assert.equal(e['nt-mtu'].value,'1200');assert.equal(e['nt-mtu-msg'].textContent,'');assert.deepEqual(questions,[]);
 `)
}

func TestNodeMTUProbeReference(t *testing.T) {
	runNodeMTU(t, `
   await open('hy2',{id,running:true});answer=true;
   respond=()=>Response.json({ok:true,id,transport:'awg',probe_id:'ref',path_mtu:1420,recommended:1340,min:1000,max:1420});
   await probeNodeMTU(id);posts.length=0;respond=()=>Response.json({ok:false},{status:409});
   await saveNodeMTU(id);assert.deepEqual(posts.pop(),[BASE+'/api/nodes/mtu',{id,mtu:1340,transport:'awg',probe_id:'ref'}]);
   assert.match(e['nt-mtu-msg'].textContent,/повторите подбор/i);
   typeMTU('1299');await saveNodeMTU(id);assert.deepEqual(posts.pop(),[BASE+'/api/nodes/mtu',{id,mtu:1299,transport:'awg'}]);
 `)
}

func TestNodeMTUConfirm(t *testing.T) {
	runNodeMTU(t, `
   for(route of [null,{mode:'optimal',active:'ipv6'},{}]){
     await open('ws');assert(e['nt-mtu-apply'].disabled);await saveNodeMTU(id);
   }
   route={mode:'legacy',active:'legacy',running:false};await open('tcp');
   assert(!e['nt-mtu-apply'].disabled);
   for(const input of ['','-1','1','999','1421','1000.2','1e3','1234x']){
     typeMTU(input);await saveNodeMTU(id);assert.equal(e['nt-mtu-msg'].style.color,'var(--bad)');
   }
   assert.deepEqual(questions,[]);assert.deepEqual(posts,[]);
   typeMTU('1200');await saveNodeMTU(id);assert.match(questions.pop(),/1200.*перерыв/i);assert.deepEqual(posts,[]);
   let decide;answer=new Promise(r=>decide=r);
   const pending=saveNodeMTU(id);await saveNodeMTU(id);await probeNodeMTU(id);assert.equal(questions.length,1);
   route={mode:'auto',active:'ipv4'};await initNodePath(id);decide(true);await pending;
   assert.deepEqual(posts,[]);assert(e['nt-mtu-apply'].disabled);
   route={mode:'legacy',active:'legacy',running:false};await initNodePath(id);assert(!e['nt-mtu-apply'].disabled);
   answer=new Promise(r=>decide=r);const old=saveNodeMTU(id);await open('ws');decide(true);await old;
   assert.deepEqual(posts,[]);assert.equal(e['nt-mtu-msg'].textContent,'');
 `)
}

func TestNodeMTUReceipts(t *testing.T) {
	runNodeMTU(t, `
   answer=true;
   const job_id='mtu/?',ack={ok:true,id,job_id,status:'pending'},done={id,job_id,kind:'mtu',done:true,status:'applied',transport:'awg',mtu:1200};
   const accepted=(d=ack)=>Response.json(d,{status:202}),statusURL=BASE+'/api/nodes/apply-status?id=n%2F%3F&job_id=mtu%2F%3F';
   let responses=[];
   respond=()=>reply(responses.shift());
   async function failed(first,last){
     await open('hy2',{id,running:true});typeMTU('1200');responses=last?[first,last]:[first];gets.length=posts.length=0;
     await saveNodeMTU(id);assert.match(questions.pop()||'',/1200/);assert.equal(posts.length,1);assert.deepEqual(gets,last?[statusURL]:[]);
     assert.equal(e['nt-mtu-msg'].style.color,'var(--bad)');assert.doesNotMatch(e['nt-mtu-msg'].textContent,/PRIVATE|применён/);
     assert.equal(e['nt-mtu'].value,'1200');assert(!e['nt-mtu-apply'].disabled);
   }
   for(const bad of [{ok:false},{ok:undefined},{error:'PRIVATE'},{done:true},{status:'applied'},{id:'other'},{job_id:''},{job_id:'  '},{job_id:id}])await failed(accepted({...ack,...bad}));
   for(const bad of [null,Response.json(ack),Response.json(ack,{status:500}),new Response('PRIVATE',{status:202}),new Response(JSON.stringify(ack),{status:202,headers:{'Content-Type':'text/html'}})])await failed(bad);
   for(const bad of [{id:'other'},{transport:'ws-tls'},{transport:undefined},{done:false},{done:undefined},{job_id:'other'},{kind:'node_ssh'},
       {mtu:undefined},{mtu:'1200'},{mtu:1100},{status:'error'},{ok:false},{ok:'false'},{error:'PRIVATE'}])await failed(accepted(),{...done,...bad});
   for(const bad of [new Response('PRIVATE'),Response.json(done,{status:500}),Response.json(done,{status:202})])await failed(accepted(),bad);
   for(const mtu of [0,999,1421,1234.5]){
     responses=[accepted(),{...done,mtu}];typeMTU('0');await saveNodeMTU(id);
     assert.equal(e['nt-mtu-msg'].style.color,'var(--bad)');assert.equal(e['nt-mtu'].value,'0');
   }
   for(const [type,transport,input] of [['hy2','awg','1200'],['grpc','grpc-tls','0']]){
     await open(type,{id,running:type==='hy2'});e['ns-tunnel'].value='xhttp-reality';typeMTU(input);
     responses=[accepted(),{id,job_id,kind:'mtu',status:'pending',done:false},{...done,transport}];posts.length=gets.length=0;
     await saveNodeMTU(id);assert.deepEqual(posts,[[BASE+'/api/nodes/mtu',{id,mtu:+input,transport}]]);
     assert.deepEqual(gets,[statusURL,statusURL]);assert.equal(+e['nt-mtu'].value,1200);
     assert.equal(e['nt-mtu-msg'].style.color,'var(--ok)');assert.match(e['nt-mtu-msg'].textContent,/1200/);
     if(input==='0')assert.match(e['nt-mtu-msg'].textContent,/общ/);
   }
   let release;respond=url=>url===statusURL?new Promise(r=>release=r):accepted();
   await open('hy2',{id,running:true});typeMTU('0');posts.length=0;
   const late=saveNodeMTU(id);await tick();await saveNodeMTU(id);assert.equal(posts.length,1);
   await open('tcp');typeMTU('1270');release(Response.json(done));await late;
   assert.equal(e['nt-mtu'].value,'1270');assert.equal(e['nt-mtu-msg'].textContent,'');
 `)
}

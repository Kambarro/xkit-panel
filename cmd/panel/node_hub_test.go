package main

import (
	"strings"
	"testing"
)

func TestNodeHubSections(t *testing.T) {
	html := nodeControlsHTML(t)
	hub := fnBody(html, "async function openNodeHub(", "let passportPollTimer")
	for key, actions := range map[string][]string{
		"connection": {"ns-tunnel", "changeTransport(", "nodePathControl()", "probeNodeMTU(", "saveNodeMTU(", "openNodeSurvey(", "openNodeTunnelEdit(", "stopNodeAWG("},
		"balance":    {"ns-priority", "ns-price", "ns-capacity", "doFailover("},
		"service":    {"nodeReboot(", "nodeVersions(", "openNodeAgent(", "openNodePassport(", "migrateLegacySSH(", "migrateNodeSite("},
		"rental":     {"rentEditor()", "openNodeBilling("},
		"danger":     {"toggleNode(", "deleteNodeUI"},
	} {
		_, section, ok := strings.Cut(hub, `data-node-section="`+key+`"`)
		if !ok {
			t.Errorf("missing group: %s", key)
			continue
		}
		section, _, _ = strings.Cut(section, "</details>")
		for _, action := range actions {
			if !strings.Contains(section, action) {
				t.Errorf("lost %s in %s", action, key)
			}
		}
	}
	if strings.Count(hub, `onclick="nodeCheck(`) != 1 || strings.Contains(hub, `onclick="testTunnel(`) || strings.Contains(hub, `onclick="openAWGCascade(`) {
		t.Fatal("one health check and one AWG control required")
	}
	if !strings.Contains(hub, "nodeStatusBadge(n)") || !strings.Contains(hub, "openNodeQuality(") {
		t.Fatal("health and history must remain available")
	}
}

func TestNodeHubResults(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(")+uiFunctionBetween(t, "const checkLabels=", "async function nodeVersions(")+`
 const assert=require('node:assert/strict'),BASE='/lab',tr=(a,b)=>locale==='en'?b:a;
 let locale='en';assert.equal(checkText('Lab: агент'),'Lab: agent');assert.equal(checkText('Lab: SSH'),'Lab: SSH');
 assert.equal(checkText('Не удалось разобрать ответ'),'Could not parse the response');
 locale='ru';assert.equal(checkText('Lab: агент'),'Lab: агент');
 const result={isConnected:true,dataset:{},innerHTML:''},button={disabled:false};
 const badge={},page={dataset:{id:'a/b'},querySelector:()=>badge};
 const document={getElementById:k=>k==='nm-body'?result:k==='node-page'?page:button};
 let response,urls=[];
 async function fetch(url){urls.push(url);return response}
 (async()=>{
 const ssh={name:'SSH доступ',ok:true,detail:'<bad>'},tunnel={name:'Туннель',ok:true,detail:'OK'};
 const good={id:'a/b',full:true,healthy:true,total:2,passed:2,checks:[ssh,tunnel]};
 for(const body of [good,{...good,healthy:false,passed:1,checks:[ssh,{...tunnel,ok:false,detail:'failure'}]}]){
  response=Response.json(body);await nodeCheck('a/b');assert.equal(urls.at(-1),'/lab/api/nodes/check?id=a%2Fb&full=1');
  assert.equal(result.dataset.state,body.healthy?'ok':'warning');assert(!result.innerHTML.includes('<bad>'));assert.equal(button.disabled,false);
 }
 const checked={...good,healthy:false,passed:1,checks:[ssh,{...tunnel,ok:false}],ssh_status:'available',ssh_checked_at:Math.floor(Date.now()/1000)};
 response=Response.json(checked);await nodeCheck('a/b');assert.match(badge.outerHTML,/Сервер \(SSH\): Доступен/);
 page.dataset.id='b';badge.outerHTML='other';response=Response.json(checked);await nodeCheck('a/b');
 assert.equal(badge.outerHTML,'other');page.dataset.id='a/b';assert.equal(urls.length,4);
 const old={...good,full:undefined,checks:[ssh,{...tunnel,name:'Туннель отвечает (проба)'}]};
 for(const r of [Response.json(old),Response.json({...good,full:undefined}),Response.json({...old,full:true}),Response.json({...good,checks:[tunnel,tunnel]}),
   new Response('<html>PRIVATE</html>'),Response.json({...good,id:'b'}),Response.json({...good,checks:[]}),Response.json({...good,passed:0}),Response.json(good,{status:500})]){
  response=r;await nodeCheck('a/b');assert.equal(result.dataset.state,'error');assert(!result.innerHTML.includes('PRIVATE'));assert.equal(button.disabled,false);
 }
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeHubAWGRuntime(t *testing.T) {
	runUIJavaScript(t, uiHintJS(t) + uiEscapingFunction(t)+uiFunctionBetween(t, "async function openNodeHub(", "async function loadNodeFacts(")+uiFunctionBetween(t, "async function loadNodeAWG(", "async function stopNodeAWG(")+`
 const assert=require('node:assert/strict'),BASE='/lab',locale='ru',tr=ru=>ru,screenVisit=0,sshMigrations=new Set();
 const stub=()=>'',nodeTunnelLabel=stub,nodeStatusBadge=stub,flag=stub,nodeRentText=stub,rentEditor=stub,nodeTunnelOptions=stub,nodePathControl=stub,actionTile=stub;
 const bindRent=stub,bindNodeSettings=stub,initNodePath=stub,loadCountries=stub,loadNodeMTU=stub,loadNodeFacts=stub,setTimeout=f=>f();
 const id='n/?',calls=[],document={querySelector:()=>null,getElementById:k=>elements[k]};
 let expertMode=false,stored=false,reply,elements;
 function modal(html){
   const stop=html.match(/<button[^>]+onclick="stopNodeAWG[^>]*>/)?.[0];
   elements={'ns-tunnel':{isConnected:true},'node-awg-state':{textContent:''},'node-awg-stop':stop&&{hidden:stop.includes('hidden')}};
 }
 async function fetch(url,o){
   if(url===BASE+'/api/nodes')return Response.json([{id,awg_cascade:stored}]);
   calls.push([url,o.method||'GET']);if(!reply)throw Error('offline');return Response.json(reply);
 }
 async function open(){await openNodeHub(id);await new Promise(r=>setImmediate(r));return elements['node-awg-state'].textContent}
 (async()=>{
   await open();assert.deepEqual(calls,[]);
   expertMode=true;reply={id,running:true,socks_port:1081,awg_port:51821};
   const ports=await open();assert.deepEqual(calls,[[BASE+'/api/nodes/awg-cascade?summary=1&id=n%2F%3F','GET']]);
   assert.match(ports,/1081.*51821/);assert.equal(elements['node-awg-stop']?.hidden,false);
   reply={id,running:false};assert.match(await open(),/не запущен/);assert.ok(elements['node-awg-stop'].hidden);
   for(stored of [false,true])for(reply of [null,{id:'wrong',running:true},{id}]){
     assert.match(await open(),/не подтверждена/);assert.equal(elements['node-awg-stop'].hidden,!stored);
   }
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeHubSurveyRefused(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "async function openNodeSurvey(", "async function loadSurveyAddresses(")+`
 const assert=require('node:assert/strict'),tr=ru=>ru,modal=()=>false,nodePathControl=()=>'';
 const calls=[],document={getElementById:id=>{calls.push(id);return {}}};
 const initNodePath=()=>calls.push('path'),loadSurveyAddresses=()=>calls.push('addresses'),pollNodeSurvey=()=>calls.push('poll');
 openNodeSurvey('n','Node','').then(()=>assert.deepEqual(calls,[])).catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeHubConfirmToggle(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function toggleNode(", "async function deleteNodeUI(")+`
 const assert=require('node:assert/strict'),BASE='/lab',locale='ru',tr=(a,b)=>a;
 let yes=false,writes=0,closed=0,reply={};const askPanel=async()=>yes,closeModal=()=>closed++,show=()=>{},toast=()=>{};
 const root={isConnected:true},document={getElementById:()=>root};
 async function fetch(url,o){writes++;assert.deepEqual(JSON.parse(o.body),{id:'n',enabled:false});return Response.json(reply)}
 (async()=>{
  await toggleNode('n',false);assert.equal(writes,0);
  yes=true;for(reply of [{ok:false},{ok:true,id:'b',enabled:false},{ok:true,id:'n',enabled:true}]){await toggleNode('n',false);assert.equal(closed,0)}
  reply={ok:true,id:'n',enabled:false};await toggleNode('n',false);assert.equal(closed,1);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

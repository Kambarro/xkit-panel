package main

import (
	"bytes"
	"context"
	"html/template"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestNodeFreshnessNetwork(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function panelNetwork(", "const fetch=panelNetwork(")+uiFunctionBetween(t, "function show(id)", "document.querySelectorAll('[data-screen]').forEach(b=>")+uiFunctionBetween(t, "async function loadScreen(", "window.__provisionWatch=")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',screenOffsets=new Map(),scrollY=0;
 const noop=()=>'',tr=(ru,en)=>en,window={scrollTo:noop},paintScene=noop,applyExpert=noop,stopClientActivity=noop;
 const loadNodesQuality=noop,pollProvisioningNodes=noop,refreshBalancerMenu=noop,trafficHeaderLabel=noop,updateRent={};
 const nodeBarClass=noop,nodeRentLabel=noop,trafficCell=noop,trafficPeriodTag=noop,nodeSettingsButton=noop,
   flag=noop,escHtml=String,nodeStatusBadge=n=>n.health;
 let screenVisit=0,current='nodes',release,mode='bad';
 const notice={querySelector:()=>({})},table={},nodes={querySelectorAll:()=>[],classList:{contains:()=>false}};
 const document={querySelector:()=>({id:current}),querySelectorAll:()=>[],
   getElementById:id=>({nodes,'nodes-table':table,'nodes-cards':{},'nodes-stale':notice}[id])};
 const calls=[],tick=()=>new Promise(setImmediate);
 let fetch=panelNetwork('',async(url,{signal})=>{
   calls.push(url);
   if(mode==='hang')return new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(signal.reason)));
   if(mode==='slow'){await new Promise(r=>release=r);return Response.json([{id:'n',health:'alive',enabled:true}]);}
   return Response.json(mode==='bad'?{error:'PRIVATE'}:[{id:'n',health:mode,enabled:true}]);
 },noop,150);
 (async()=>{
   await loadScreen('nodes');assert.equal(notice.hidden,false);assert.equal(window.__nodesCache,undefined);
   mode='alive';await loadScreen('nodes');assert.equal(notice.hidden,true);assert.match(table.innerHTML,/alive/);
   mode='hang';const hung=loadScreen('nodes');await tick();assert.equal(notice.hidden,false);
   await hung;assert.equal(notice.hidden,false);assert.equal(window.__nodesCache[0].health,'alive');
   mode='slow';const old=loadScreen('nodes');await tick();current='other';
   show('nodes');mode='down';release();await old;await tick();
   assert.equal(calls.length,5,'new visit reused an earlier in-flight response');
   assert.equal(notice.hidden,true);assert.match(table.innerHTML,/down/);
   // Out-of-order completions must not overwrite a newer success or dismiss a newer error.
   let finish;const late=()=>new Promise(r=>finish=r);
   const fresh=()=>Response.json([{id:'n',health:'alive',enabled:true}]);
   const fail=()=>new Response(null,{status:503});
   for(const [first,last,stale] of [[fail,fresh,false],[fresh,fail,true]]){
     fetch=late;
     const firstRead=loadScreen('nodes');fetch=last;await loadScreen('nodes');
     finish(first());await firstRead;assert.equal(notice.hidden,!stale);
   }
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

// Like TestTransportBrowser: run in a private network namespace, intercept every request.
func TestNodeFreshnessBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("set XKIT_UI_CHROMIUM to a Chromium executable")
	}
	var html bytes.Buffer
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	if err := tmpl.Execute(&html, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
 const {chromium}=require('playwright'),assert=require('node:assert/strict');
 const html=require('fs').readFileSync(0,'utf8');
 (async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 for(const expert of [false,true]){
   const page=await browser.newPage({serviceWorkers:'block',reducedMotion:'reduce'});
   page.setDefaultTimeout(8000);
   const errors=[],posts=[],reads=[];
   page.on('pageerror',e=>errors.push(e.message));
   const node={id:'n',name:'Lab',host:'192.0.2.1',priority:1,enabled:true,health:'alive',country:'DE',latency_ms:17,tunnel:'hysteria2'};
   const quality='nodes/quality/all?period=24h';
   let dashboardNode=node;
   const fixture=k=>({nodes:[node],dashboard:{nodes:[dashboardNode]},[quality]:{nodes:[node]},'setup-status':{complete:true},
     'settings?key=expert_mode':{value:expert?'1':'0'},'countries/reference':[],rental:{id:'n',target:'node',expiry:0}}[k]||{});
   let fail='',hold='',release;
   await page.route('**/*',async route=>{
     const req=route.request(),u=new URL(req.url());
     if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
     if(req.method()!=='GET'){posts.push(u.pathname);return route.abort()}
     const batch=u.pathname.endsWith('/panel-snapshot');
     const keys=batch?u.searchParams.getAll('read'):[u.pathname.replace('/lab/api/','')+u.search];
     reads.push(keys);
     if(fail==='network'&&keys.includes('nodes'))return route.abort('failed');
     const results=keys.map(k=>({status:k===fail?503:200,body:structuredClone(fixture(k))}));
     if(hold&&keys.includes(hold))await new Promise(r=>release=r);
     return batch?route.fulfill({json:{results}}):route.fulfill({status:results[0].status,json:results[0].body});
   });
   await page.goto('http://127.0.0.1/lab/');
   await page.waitForFunction(mode=>expertMode===mode&&document.querySelector('.dash-node'),expert);
   await page.evaluate(()=>clearInterval(liveClock));
   const el=s=>page.locator(s),text=s=>el(s).innerText();
   const refresh=()=>page.evaluate(()=>loadScreen('nodes'));
   const list='#nodes-table',cards='#nodes-cards';
   fail='dashboard';await page.evaluate(()=>loadScreen('dash'));
   assert.match(await text('#dash-nodes'),/устарел/i);
   for(const id of ['dk-nodes','dash-nodes-alive','nav-nodes'])assert.doesNotMatch(await text('#'+id),/1\/1/);
   fail='';await page.evaluate(()=>refreshKPI());
   await page.waitForFunction(()=>document.querySelector('#dash-nodes').innerText.includes('VPN: Доступен'));
   await page.evaluate(()=>show('nodes'));await el('#nodes-table .node-link').waitFor();
   assert.match(await text(list),/VPN: Доступен/);
   assert.equal(reads.filter(keys=>keys.includes('nodes')).length,1);
   assert.ok(reads.some(keys=>keys.includes('nodes')&&keys.includes(quality)));
   await page.evaluate(()=>show('dash'));fail='nodes';
   await page.evaluate(()=>show('nodes'));await page.waitForFunction(()=>!loadScreen.nodes);
   assert.equal(reads.filter(keys=>keys.includes('nodes')).length,2);
   for(const [width,view] of [[1366,list],[390,cards],[320,cards]]){
     await page.setViewportSize({width,height:820});
     assert.match(await text(view),/устарел/i,'unmarked old VPN status after failed snapshot item');
     assert.doesNotMatch(await text(view),/VPN: (Не)?[Дд]оступен/);
     assert.match(await text(view),/Lab/);
     assert.equal(await el(view+' .sbar-ok').count(),0);
     assert(await el(view).evaluate(e=>e.scrollWidth<=e.clientWidth&&document.documentElement.scrollWidth===innerWidth));
   }
   assert(await el('#nodes-stale').isVisible());assert.doesNotMatch(await text('#nav-nodes'),/1\/1/);
   fail='';node.health='down';await refresh();
   assert.match(await text(cards),/VPN: Недоступен/);assert(await el('#nodes-stale').isHidden());
   await page.evaluate(()=>{locale='en';document.documentElement.dataset.theme='light';applyLang()});
   fail=quality;await refresh();await page.waitForLoadState('networkidle');
   assert.match(await text('#nodes-quality'),/stale/i);assert(await el('#nodes-stale').isHidden());
   fail='network';await refresh();assert.match(await text(cards),/stale/i);
   fail='';await refresh();assert.match(await text(cards),/VPN: Unavailable/);
   node.health='provisioning';await refresh();
   assert(await el(cards+' [data-provision-health]').count());
   node.health='down';fail='nodes';await page.evaluate(()=>openNodeHub('n'));
   assert(await page.evaluate(()=>[...document.querySelectorAll('[data-provision-health]')].every(b=>b.firstElementChild)),
     'an installation receipt would dereference the removed health label');
   assert.match(await text(cards),/stale/i,'direct node read failed');
   fail='';await el('#nodes-stale button').click();await el('#nodes-stale').waitFor({state:'hidden'});
   // Opening the editor reads /nodes independently of the last dashboard snapshot.
   await page.evaluate(()=>show('dash'));await page.waitForFunction(()=>!loadDash.pending);
   dashboardNode={...node};node.health='alive';await page.evaluate(()=>openNodeHub('n'));
   await page.evaluate(()=>refreshKPI());
   assert.match(await text('.node-heading'),/VPN: Unavailable/,'unchanged KPI did not reconcile the open editor');
   node.health='down';dashboardNode=node;
   await page.evaluate(()=>{closeModal();show('nodes')});await page.waitForFunction(()=>!loadScreen.nodes);
   await el(cards+' .node-link').click();await el('#ns-note').fill('draft');
   await page.evaluate(()=>window.editor=document.getElementById('node-page'));
   hold='nodes';
   const pending=refresh();pending.catch(()=>{});
   while(!release)await new Promise(r=>setTimeout(r,10));
   assert.match(await text(cards),/stale/i);
   await page.evaluate(()=>window.dispatchEvent(new Event('offline')));
   assert.match(await text('.node-heading'),/stale/i);
   hold='';release();await pending;
   assert.match(await text(cards),/stale/i,'pre-offline reply cleared the warning');
   node.health='alive';await refresh();assert.match(await text(cards),/VPN: Available/);
   fail='sysstats';await page.evaluate(()=>refreshSidebar());
   await page.waitForFunction(()=>!document.getElementById('nodes-stale').hidden);
   fail='';await page.evaluate(()=>refreshSidebar());
   await page.waitForFunction(()=>document.getElementById('nodes-stale').hidden);
   assert.match(await text('.node-heading'),/VPN: Available/);
   assert(await el('#node-page').evaluate(e=>e===window.editor));assert.equal(await el('#ns-note').inputValue(),'draft');
   await page.evaluate(()=>show('dash'));await page.waitForFunction(()=>!loadDash.pending);
   fail='dashboard';await page.evaluate(()=>refreshKPI());
   assert.match(await text('.node-heading'),/stale/i,'open node kept old status over dashboard failure');
   fail='';node.health='down';await page.evaluate(()=>refreshKPI());
   assert.match(await text('.node-heading'),/VPN: Unavailable/);
   node.health='alive';await page.evaluate(()=>refreshKPI());
   assert.match(await text('#dash-nodes'),/VPN: Available/);assert.match(await text('.node-heading'),/VPN: Available/);
   for(const [health,expected] of [['down',/VPN: Unavailable/],['alive',/VPN: Available/]]){
     fail='sysstats';await page.evaluate(()=>refreshSidebar());
     assert.match(await text('.node-heading'),/stale/i);
     fail='';dashboardNode={...node,health};
     const start=reads.length;
     // One live tick: the recovery snapshot returns before any sidebar retry of the old list.
     await page.evaluate(()=>Promise.all([refreshSidebar(),refreshKPI()]));
     await page.waitForFunction(()=>!loadScreen.nodes);
     assert.match(await text('#dash-nodes'),expected);
     assert.match(await text('.node-heading'),expected,'late list replaced the dashboard status');
     await page.evaluate(()=>refreshKPI());
     assert.match(await text('.node-heading'),expected,'unchanged KPI left a stale status');
     assert.deepEqual(reads.slice(start).flat().filter(k=>k==='nodes'||k===quality),[]);
     // A background list refresh (e.g. installation completion) can still finish last.
     await refresh();
     assert.match(await text('.node-heading'),expected,'background list overrode the visible dashboard');
     fail='dashboard';await page.evaluate(()=>refreshKPI());
     fail='';await refresh();
     assert.match(await text('.node-heading'),/stale/i,'background list cleared a dashboard error');
     await page.evaluate(()=>refreshKPI());
     assert.match(await text('.node-heading'),expected);
     node.health=health;
   }
   assert(await el('#node-page').evaluate(e=>e===window.editor));
   assert.equal(await el('#ns-note').inputValue(),'draft');
   assert.deepEqual(errors,[]);assert.deepEqual(posts,[]);await page.close();
 }
 }finally{await browser.close()}
 })().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = &html
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

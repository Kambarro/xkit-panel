package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestAddNodeButtonsWired(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`<button\b[^>]*data-i18n="add_node"[^>]*>`)
	buttons := re.FindAllString(string(data), -1)
	if len(buttons) < 2 {
		t.Fatalf("ожидались кнопки добавления ноды на дашборде и вкладке, найдено %d", len(buttons))
	}
	for _, button := range buttons {
		if !strings.Contains(button, `onclick="openAddNode()"`) {
			t.Errorf("кнопка добавления ноды без openAddNode(): %s", button)
		}
	}
}

func TestAddNodeHostHasSSHPortHint(t *testing.T) {
	html := nodeControlsHTML(t)
	start := strings.Index(html, "function openAddNode()")
	end := strings.Index(html[start:], "function genPassword")
	form := html[start : start+end]
	if !strings.Contains(form, "Можно указать порт SSH через двоеточие: 1.2.3.4:2222 (по умолчанию 22)") {
		t.Fatal("host field has no SSH port hint")
	}
}

func TestAddNodeFormPassesOptionalName(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "function openAddNode()")
	end := strings.Index(html, "function genPassword")
	if start < 0 || end <= start {
		t.Fatal("не найден блок формы добавления ноды")
	}
	form := html[start:end]
	if !strings.Contains(form, `name="name"`) {
		t.Error("в экспертной форме нет поля имени ноды")
	}
	if !strings.Contains(form, `name:f.get('name')`) {
		t.Error("имя ноды не передаётся в POST /api/nodes/add")
	}
	if strings.Contains(form, `name="name" required`) {
		t.Error("имя должно быть необязательным: backend подставляет страну и host")
	}
}

func TestAddNodeFormModes(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
let expertMode=false,posted;
const toast=()=>{};
async function fetch(url,opts){posted=JSON.parse(opts.body);return new Response('invalid',{status:400})}
(async()=>{
 for(locale of ['ru','en'])for(expertMode of [false,true]){
  openAddNode();
  const names=[...html.matchAll(/name="(\w+)"/g)].map(m=>m[1]);
  assert.deepEqual(names,['host','ssh_pass','country',...(expertMode?['name','tunnel','path_mode']:[])]);
  assert.match(html,/<details id="add-rent"(?![^>]*open)[^>]*>\s*<summary[^>]*>[^<]+<\/summary>\s*<fieldset data-rent/s);
  assert.match(html,/name="host"[^>]+>[^]*HTTPS[^]*name="ssh_pass"/);
  assert.doesNotMatch(html,/балансировщик настроит|tuned automatically/);
  if(expertMode){
   assert.doesNotMatch(html,/<input[^>]*name="name"[^>]*required/);
   assert.match(html,/name="tunnel"[^>]*><option value="xhttp-reality"/);
   assert.match(html,/name="path_mode"[^>]*><option value="legacy"/);
  }
  const target=form().set('name','Frankfurt').set('path_mode','optimal').set('tunnel','reality');
  await addNode({preventDefault(){},target});
  const base={country:'DE',host:'192.0.2.1:2222',ssh_pass:'test'};
  assert.deepEqual(posted,expertMode?{...base,name:'Frankfurt',path_mode:'optimal',tunnel:'reality'}:
    {...base,path_mode:'legacy',tunnel:'xhttp-reality'});
 }
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

const addNodeFixture = `
const expertMode=false,requests=[],screens=[],notices=[];
let respond=()=>new Response('invalid',{status:400}),closed=0;
const closeModal=()=>closed++,show=id=>screens.push(id),loadScreen=show,toast=(text,ok=true)=>notices.push({text,ok});
window.__provisionWatch=Object.create(null);
const receipt={status:'provisioning',node:{ID:'node-de-0123456789abcdef',Host:'192.0.2.1',SSHPort:2222,Country:'DE',Health:'provisioning'}};
async function fetch(url,opts){requests.push([url,opts]);return respond()}
const submit=target=>addNode({preventDefault(){},target});
`

func TestAddNodeSubmitOnce(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+addNodeFixture+`
(async()=>{
 openAddNode();const target=form();let release;
 respond=()=>new Promise(r=>release=r);
 const adding=submit(target);await new Promise(setImmediate);const duplicate=submit(target);
 assert.equal(requests.length,1);assert.equal(target.querySelector('[type=submit]').disabled,true);
 assert.ok(root.waitForRent(true));assert.equal(closed,0);assert.equal(notices.length,0);
 const [url,opts]=requests[0];assert.equal(url,BASE+'/api/nodes/add');assert.equal(opts.method,'POST');
 assert.equal(opts.redirect,'error');assert.ok(opts.signal instanceof AbortSignal);
 release(Response.json(receipt));await Promise.all([adding,duplicate]);await submit(target);
 assert.equal(requests.length,1);assert.equal(closed,1);assert.deepEqual(screens,['nodes']);
 assert.equal(window.__provisionWatch[receipt.node.ID],true);assert.equal(notices.length,1);
 assert.match(notices[0].text,/установк.*запущена/i);assert.doesNotMatch(notices[0].text,/готов|маршрут|сайт/i);
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestAddNodeRefusalOrUncertain(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+addNodeFixture+`
(async()=>{
 openAddNode();let target=form();
 for(const c of ['','UNKNOWN']){await submit(target.set('country',c));assert.equal(requests.length,0)}
 target.set('country','DE');type('3');
 for(const code of [400,409]){
  respond=()=>new Response('invalid',{status:code});const before=requests.length;await submit(target);
  assert.equal(requests.length,before+1);assert.equal(target.querySelector('[type=submit]').disabled,false);
  assert.equal(target.querySelector('fieldset').disabled,false);assert.equal(fields.days.value,'3');
  assert.ok(target.querySelector('[data-add-status]').textContent);
 }
 const bad=[{},null,{...receipt,status:'done'},{...receipt,ok:false},{...receipt,error:'oops'},
   ...[{}, {ID:''},{ID:' '},{ID:123},{ID:'a/?'},{ID:'n',Country:'FR'},{ID:'n',Host:'other'},{ID:'n',Health:'alive'}].map(node=>({status:'provisioning',node}))];
 for(respond of [()=>{throw Error('offline')},()=>new Response('bad gateway',{status:502}),()=>new Response('not json'),
   ()=>new Response('{',{headers:{'Content-Type':'application/json'}}),...bad.map(d=>()=>Response.json(d))]){
  openAddNode();target=form();const before=requests.length;await submit(target);await submit(target);
  assert.equal(requests.length,before+1);assert.equal(closed,0);assert.ok(!notices.some(x=>x.ok));
  assert.equal(target.querySelector('[type=submit]').disabled,true);
  assert.match(target.querySelector('[data-add-status]').textContent,/список нод/i);
  assert.equal(target.querySelector('[data-check-nodes]').hidden,false);
  assert.deepEqual(Object.keys(window.__provisionWatch),[]);
 }
 locale='en';openAddNode();target=form();respond=()=>{throw Error('offline')};await submit(target);
 assert.match(target.querySelector('[data-add-status]').textContent,/node list/i);
 openAddNode();target=form();respond=()=>{target.isConnected=false;return Response.json(receipt)};await submit(target);
 assert.equal(closed,0);assert.ok(!notices.some(x=>x.ok));
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestAddNodeReceiptMatchesForm(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+addNodeFixture+`
(async()=>{
 window.__nodesCache=[{id:'existing'}];window.__provisionWatch.watched=true;
 document.getElementById=k=>k==='rental-list'?{rentals:{nodes:[{id:'dashboard'}]}}:null;
 const {node}=receipt;
 for(const bad of [{ID:'n'},...[{Host:undefined},{Country:undefined},{Health:undefined},{Host:'192.0.2.1:2222'},
   {Host:'192.0.2.2'},{Country:'FR'},{Health:'alive'},{SSHPort:22},{ID:'existing'},{ID:'dashboard'},{ID:'watched'}].map(change=>({...node,...change}))]){
  openAddNode();const target=form(),before=requests.length;respond=()=>Response.json({...receipt,node:bad});
  await submit(target);await submit(target);assert.equal(requests.length,before+1);
  assert.equal(closed,0,JSON.stringify(bad));assert.equal(notices.length,0);assert.equal(screens.length,0);
  assert.equal(target.querySelector('[data-check-nodes]').hidden,false);assert.deepEqual(Object.keys(window.__provisionWatch),['watched']);
 }
 for(const [input,Host,SSHPort] of [['node.example.org:02222','node.example.org',2222],['192.0.2.1','192.0.2.1',22],
  ['2001:db8::2222','2001:db8::2222',22],['[2001:db8::1]','2001:db8::1',22],['[2001:db8::1]:2222','2001:db8::1',2222]]){
  openAddNode();const target=form().set('host',input),before=requests.length,ID='node-de-'+String(before).padStart(16,'0');
  respond=()=>Response.json({...receipt,node:{...node,ID,Host,SSHPort}});await submit(target);await submit(target);
  assert.equal(requests.length,before+1);assert.equal(window.__provisionWatch[ID],true,input);assert.equal(screens.at(-1),'nodes');
 }
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func provisionUIJS(t *testing.T) string {
	t.Helper()
	return `const window={};` + uiHintJS(t) + uiEscapingFunction(t) + uiFunctionBetween(t, "function nodeDashState(", "function nodeBarClass(") + uiFunctionBetween(t, "window.__provisionWatch=", "// loadServerInfo") + `
const assert=require('node:assert/strict'),BASE='/p',tr=(ru,en)=>locale==='en'?en:ru;
let locale='ru',response,hidden=false,refreshes=0;
const id='node-de-0123456789abcdef',node={id,enabled:false,health:'provisioning',host:'192.0.2.1'};
window.__nodesCache=[node,{id:'another',enabled:true,health:'alive'}];
const rows=[{innerHTML:''},{innerHTML:''}],requests=[];
const section={classList:{contains:()=>hidden}};
const document={getElementById:key=>({nodes:section,['provision-t-'+id]:rows[0],['provision-c-'+id]:rows[1]})[key],
 querySelectorAll:s=>s==='[data-provision="'+id+'"]'?rows:[]};
async function fetch(url,opts){requests.push([url,opts.method||'GET']);return response}
const tick=async()=>{pollProvisioningNodes();await new Promise(setImmediate)};
`
}

func TestAddNodeProvisionOpenHub(t *testing.T) {
	runUIJavaScript(t, provisionUIJS(t)+uiFunctionBetween(t, "async function openNodeHub(", "async function loadNodeFacts(")+uiFunctionBetween(t, "async function loadScreen(", "window.__provisionWatch=")+`
const screenVisit=0,dashVisible=()=>false,sshMigrations=new Set(),stub=()=>'',nodeTunnelLabel=stub,flag=stub,nodeRentText=stub,rentEditor=stub,nodeTunnelOptions=stub,nodePathControl=stub,actionTile=stub;
const updateRent={},trafficHeaderLabel=stub,nodeBarClass=stub,nodeRentLabel=stub,trafficCell=stub,nodeSettingsButton=stub,trafficPeriodTag=stub,loadNodesQuality=stub,refreshBalancerMenu=stub,applyExpert=stub;
let badge,note,now=0;Date.now=()=>now;
function renderBadge(html){
 badge={get firstElementChild(){return this},dataset:{provisionHealth:html.match(/data-provision-health="([^"]+)"/)?.[1]},textContent:html,
  set outerHTML(value){renderBadge(value)},get outerHTML(){return html}};
}
function modal(html){
 renderBadge(html.match(/<header class="node-heading">.*?<\/h2>(.*?)<\/header>/)[1]);
 note={value:html.match(/<textarea id="ns-note"[^>]*>(.*?)<\/textarea>/)[1]};
 return false;
}
const byId=document.getElementById,views={'nodes-table':{},'nodes-cards':{},'node-page':{dataset:{id},querySelector:()=>badge}};
document.getElementById=k=>views[k]||byId(k);
document.querySelector=()=>null;
document.querySelectorAll=s=>s==='[data-provision-health]'&&badge?.dataset.provisionHealth?[badge]:[];
const statusFetch=fetch;
fetch=async(url,opts)=>{
 if(url!==BASE+'/api/nodes')return statusFetch(url,opts);
 if(++refreshes===2)throw Error('offline');
 return Response.json([{id:'another',enabled:true,health:'down'},refreshes<4?node:{...node,enabled:true,health:'alive'}]);
};
(async()=>{
 await openNodeHub(id);assert.match(badge.textContent,/Установка/);note.value='черновик';
 response=Response.json({id,step:7,total:7,name:'Готово',done:true,error:''});await tick();
 assert.equal(refreshes,2);assert.match(badge.textContent,/VPN: Неизвестно/,'done with failed list GET');
 now+=3000;await tick();now+=3000;await tick();
 assert.match(badge.outerHTML,/text-ok.*Доступен/);assert.equal(note.value,'черновик');assert.equal(requests.length,1);
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestAddNodeProvisionRefreshRetry(t *testing.T) {
	runUIJavaScript(t, provisionUIJS(t)+`
let now=0,mode='offline',release;Date.now=()=>now;
const pending=nodeStatusBadge(node);
const badges=rows.map(()=>({get firstElementChild(){return this},dataset:{provisionHealth:pending.match(/data-provision-health="([^"]+)"/)?.[1]},textContent:'Установка'}));
document.querySelectorAll=s=>s==='[data-provision-health]'?badges:[];
const done={step:7,total:7,name:'Готово',done:true,error:''};
async function loadScreen(screen){
 assert.equal(screen,'nodes');refreshes++;
 if(mode==='offline')throw Error('offline');
 if(mode==='slow')await new Promise(resolve=>release=resolve);
 if(mode==='ready'){node.health='alive';node.enabled=true}
 rows.forEach(row=>row.innerHTML='');pollProvisioningNodes();
}
(async()=>{
 response=Response.json(done);await tick();await tick();assert.equal(refreshes,1);
 const firstBadges=badges.map(b=>b.textContent);
 assert.doesNotMatch(nodeStatusBadge(node),/Установка|Доступен/,'stale list rendered after done');
 hidden=true;now+=10000;await tick();assert.equal(refreshes,1);hidden=false;
 mode='slow';await tick();assert.equal(refreshes,2,'retry the failed list read');
 now+=10000;await tick();assert.equal(refreshes,2,'no overlapping reads');
 mode='ready';release();await new Promise(setImmediate);await tick();
 assert.equal(node.health,'alive');assert.equal(refreshes,2);assert.equal(requests.length,1);
 assert.match(nodeStatusBadge(node),/Доступен/);
 for(const text of firstBadges)assert.doesNotMatch(text,/Установка|Доступен/);
 for(const row of rows)assert.match(row.innerHTML,/Установка завершена/);
 mode='stale';node.health='provisioning';refreshes=0;delete window.__provisionWatch[id];
 response=Response.json({...done,error:'failed'});await tick();await tick();assert.equal(refreshes,1,'no recursive refresh');
 for(let i=0;i<10;i++){now+=10000;await tick()}
 assert.equal(refreshes,3,'stop after two retries');assert.equal(requests.length,2);
 for(const row of rows)assert.match(row.innerHTML,/Ошибка.*failed/);
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestAddNodeProvisionProgress(t *testing.T) {
	runUIJavaScript(t, provisionUIJS(t)+`
async function loadScreen(screen){assert.equal(screen,'nodes');refreshes++;node.health='alive';node.enabled=true;rows.forEach(row=>row.innerHTML='');pollProvisioningNodes()}
(async()=>{
 assert.match(nodeStatusBadge(node),/Установка/);assert.match(nodeStatusBadge({...node,health:'down'}),/Нода отключена/);
 hidden=true;await tick();assert.equal(requests.length,0);hidden=false;
 const live={step:6,total:7,name:'Проверка сайта и агент',done:false,error:''};
 let release;response=new Promise(r=>release=r);await tick();await tick();
 assert.deepEqual(requests,[[BASE+'/api/nodes/provision-status?id='+id,'GET']]);release(Response.json(live));await new Promise(setImmediate);
 for(const row of rows){assert.match(row.innerHTML,/6\/7.*агент/i);assert.doesNotMatch(row.innerHTML,/сайт|маршрут|готово/i)}
 for(response of [new Response('gateway',{status:502}),Response.json({...live,id:'another'}),Response.json({...live,done:'false'}),
   Response.json({...live,step:9}),Response.json({...live,done:true}),Response.json({...live,step:0,name:''})]){
  await tick();assert.equal(refreshes,0);assert.match(rows[0].innerHTML,/нет данных|не подтвержд|недоступ/i);
  assert.doesNotMatch(rows[0].innerHTML,/✓/);
 }
 locale='en';response=Response.json({...live,step:7,name:'Подключение к мастеру'});await tick();
 assert.match(rows[0].innerHTML,/7\/7.*master/i);assert.doesNotMatch(rows[0].innerHTML,/100%|[а-я]|✓/i);
 response=Response.json({...live,step:7,done:true,name:'Готово'});await tick();const count=requests.length;await tick();
 assert.equal(refreshes,1);assert.equal(requests.length,count);
 for(const row of rows){assert.match(row.innerHTML,/installation complete/i);assert.doesNotMatch(row.innerHTML,/route|site|ready/i)}
 locale='ru';renderProvisionStatus(id,{...live,done:true,error:'<img onerror=bad>'});
 assert.match(rows[0].innerHTML,/Ошибка.*6\/7.*&lt;img/);assert.doesNotMatch(rows[0].innerHTML,/<img|✓/);
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

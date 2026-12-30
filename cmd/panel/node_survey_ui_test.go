package main

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestNodeHubSurveyAndDiagnostics(t *testing.T) {
	html := nodeControlsHTML(t)
	hub := fnBody(html, "async function openNodeHub(", "let passportPollTimer")
	re := regexp.MustCompile(`<button\b[^>]*onclick="openNodeSurvey\([^>]+>`)
	if len(re.FindAllString(hub, -1)) != 1 || strings.Count(hub, `onclick="nodeCheck(`) != 1 || !strings.Contains(html, `+'&full=1'`) {
		t.Fatal("node hub must retain both transport survey and tunnel check")
	}
	for _, id := range []string{"ns-tunnel", "ns-capacity", "nt-mtu", "nm-body", "ns-name"} {
		attr := `id="` + id + `"`
		if !strings.Contains(hub, attr) || strings.Count(html, attr) != 1 {
			t.Errorf("expected one hub control %s", id)
		}
	}
	for _, legacy := range []string{"toggleNodeMenu", "openNodeManage", "openNodeSettingsModal", "openNodeSettings", "testNodeTunnel", "retunnelNode", "openNodeCapacity", "openNodeTransport"} {
		if strings.Contains(html, "function "+legacy+"(") {
			t.Errorf("obsolete entry point %s", legacy)
		}
	}
	if strings.Contains(html, `[id^="nm-"]`) {
		t.Fatal("global menu listener also hides diagnostic results")
	}
}

func TestNodeSurveyTotalComesFromProgress(t *testing.T) {
	html := nodeControlsHTML(t)
	start := strings.Index(html, "function renderSurvey(")
	end := strings.Index(html[start:], "async function openNodeTunnelEdit")
	if start < 0 || end < 0 {
		t.Fatal("renderSurvey not found")
	}
	render := html[start : start+end]
	if strings.Contains(render, "const total=5") || !strings.Contains(render, "m[2]") {
		t.Fatal("survey total must come from N/M progress with fallback")
	}
}

func TestNodeSurveyCompletionKeepsResultsVisible(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function pollNodeSurvey(")
	end := strings.Index(html[start:], "async function startNodeSurvey(")
	if start < 0 || end < 0 {
		t.Fatal("не найден polling survey")
	}
	poll := html[start : start+end]
	if strings.Contains(poll, "loadScreen(") || strings.Contains(poll, "closeModal(") {
		t.Error("после survey нельзя закрывать модалку или перезагружать экран с результатами")
	}
}
func TestIsolatedSurveyUI(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node unavailable")
	}
	html := nodeControlsHTML(t)
	script := fnBody(html, "const checkLabels=", "async function nodeCheck(") + fnBody(html, "function transportPort(", "async function openNodeTunnelEdit(")
	cmd := exec.Command("node", "-")
	cmd.Stdin = strings.NewReader(uiHintJS(t) + `
const assert=require('node:assert/strict');
let locale='ru', body, start, family, addresses, markup, requests=[], pending=[], timer, confirmation;
const BASE='', tr=(ru,en)=>locale==='en'?en:ru;
const path={allowProtocol:true},box={},protocol={},expertMode=true,plans=[];
const document={getElementById:id=>({'sv-body':body,'sv-start':start,'sv-family':family,'sv-addresses':addresses,'node-path':path,'ns-protocol':protocol,'nt-plan':box,'node-page':{}}[id]),querySelectorAll:()=>[]};
const confirmNodeAction=(_,q)=>askPanel(q);
function modal(html){markup=html;body={};start={};family={value:'both'};addresses={};}
function askPanel(text){confirmation=text;return false;}
const lookups=[], posts=[],toast=()=>{};
function fetch(url,opts){
 if(url.includes('address-families'))return new Promise(resolve=>lookups.push({url,send:data=>resolve({ok:true,json:async()=>data})}));
 if(url.includes('/transport/plan?')){
   const transport=new URL(url,'https://lab.invalid').searchParams.get('transport');plans.push(transport);
   const conflict=transport==='tcp-reality';
   if(transport==='hysteria2')return Promise.resolve(Response.json({id:'b',transport,port:443,original_port:443,applicable:false,conflict:true,suggested_port:9443,shared_443:false,revision:'',reason:'сначала отключите каскад AWG'}));
   return Promise.resolve(Response.json({id:'b',transport,port:443,original_port:443,applicable:!conflict,conflict,suggested_port:conflict?9443:0,shared_443:false,revision:'r'}));
 }
 if(opts?.method==='POST'){posts.push(JSON.parse(opts.body));return Promise.resolve(Response.json({started:true,id:'b',total:5}));}
 requests.push(url);return new Promise(resolve=>pending.push(d=>resolve({ok:true,json:async()=>d})));}
function setTimeout(cb){timer=cb;return 1;}
function clearTimeout(){timer=null;}
function escHtml(v){return String(v).replaceAll('<','&lt;');}
` + script + `
initNodePath=()=>{};
(async()=>{
 const old=openNodeSurvey('a/?','old','');
 const fresh=openNodeSurvey('b',"O'Neil <img>",'');
 assert(!markup.includes('<img>'));
 assert.match(markup,/16 МиБ/);
 assert.match(markup,/80 МиБ/);assert.match(markup,/160 МиБ/);
 assert.match(markup,/value="both" selected/);
 assert.equal(lookups[0].url,'/api/nodes/address-families?id=a%2F%3F');
 lookups[1].send({ipv4:{master:'192.0.2.1',node:'<img>',state:'ready'},ipv6:{state:'node_missing'}});
 pending.pop()({isolated:true,done:true,results:[{transport:'awg',skipped:true,error:'нет <img>'},{transport:'ws-tls',ok:true,rtt_ms:12}]});
 await fresh;
 lookups[0].send({ipv4:{master:'stale',state:'verified'}});
 await new Promise(setImmediate);
 assert.match(addresses.innerHTML,/192.0.2.1/);assert.match(addresses.innerHTML,/не проверен/);
 assert.match(addresses.innerHTML,/нет адреса у ноды/i);assert.doesNotMatch(addresses.innerHTML,/stale|<img>/);
 pending.pop()({running:true,progress:'1/4'});await old;
 assert(!timer);assert.match(body.innerHTML,/Пропущено/);assert.doesNotMatch(body.innerHTML,/img/);
 assert.doesNotMatch(body.innerHTML,/восстанов|<img>/i);
 assert.deepEqual(plans,['ws-tls']);assert.match(body.innerHTML,/data-survey-transport="ws-tls"/);
 await changeTransport('b','awg');assert.match(confirmation,/обрыв/i);
 box.selection={id:'b',transport:'ws-tls',original:443,port:9443};
 await changeTransport('b','ws-tls');assert.match(confirmation,/443 → 9443.*обрыв/i);assert.equal(requests.length,2);
 const legacy=openNodeSurvey('b','B','');pending.pop()({done:true,restored:true,best:'ws-tls',results:[{transport:'ws-tls',ok:true,rtt_ms:12}]});await legacy;
 assert.match(body.innerHTML,/Старый отчёт/);assert.deepEqual(plans,['ws-tls','ws-tls']);
 assert.doesNotMatch(body.innerHTML,/data-survey-transport=|лучший/);
 locale='en';const english=openNodeSurvey('b','B','');pending.pop()({isolated:true,done:true,error:'Нет доступной пары адресов мастера и ноды',results:[{family:'ipv6',transport:'awg',skipped:true,error:'Нет проверяемой пары адресов'}]});await english;
 assert.doesNotMatch(body.innerHTML,/[а-яё]/i);
 assert.match(body.innerHTML,/Skipped/);assert.doesNotMatch(body.innerHTML,/restore/i);
 for(const lang of ['ru','en']){
   locale=lang;
   const skipped=openNodeSurvey('b','B','awg');
   pending.pop()({isolated:true,done:true,results:[{family:'ipv6',transport:'ws-tls',skipped:true,error:'Недоступны компоненты проверки этого семейства адресов'}]});
   await skipped;
   assert.match(body.innerHTML,lang==='ru'?/IPv6.*Пропущено.*Недоступны компоненты проверки этого семейства адресов/s:/IPv6.*Skipped.*components.*address family/is);
   if(lang==='en')assert.doesNotMatch(body.innerHTML,/[а-яё]/i);
 }
 const ready=openNodeSurvey('b','B','ws-tls');pending.pop()({isolated:true,done:true,best:'awg',results:[{transport:'awg',ok:true,rtt_ms:20,download_mbps:25}]});await ready;
 assert.match(body.innerHTML,/data-survey-transport="awg"/);assert.match(body.innerHTML,/25.0 Mbps/);assert.match(body.innerHTML,/best/);
 plans.length=0;const dual=openNodeSurvey('b','B','awg');
 const results=['ipv4','ipv6'].flatMap(family=>['awg','tcp-reality','xhttp-reality','ws-tls','hysteria2'].map(transport=>({family,transport,ok:true,rtt_ms:15})));
 pending.pop()({done:true,isolated:true,results,best:'awg',best_family:'ipv6'});await dual;
 assert.deepEqual(plans,['tcp-reality','xhttp-reality','ws-tls','hysteria2']);
 assert.doesNotMatch(body.innerHTML,/ · best|recommendation/);
 assert.equal(body.innerHTML.match(/data-survey-transport=/g)?.length,3);
 const rows=body.innerHTML.split('data-survey-family=').slice(1);assert.equal(rows.length,10);
 assert.match(rows[5],/^"ipv6".*AWG/s);
 assert.match(rows[1],/9443/);assert.doesNotMatch(rows[4],/data-survey-transport=/);
 for(const row of rows.slice(5))assert.doesNotMatch(row,/data-survey-transport=/);
 assert.doesNotMatch(body.innerHTML,/diagnostic only/i);
 plans.length=0;const failed=openNodeSurvey('b','B','awg');
 pending.pop()({done:true,isolated:true,best:'hysteria2',results:[{transport:'hysteria2',ok:true,rtt_ms:13},{transport:'ws-tls',ok:true,rtt_ms:0}]});await failed;
 assert.deepEqual(plans,['hysteria2']);assert.doesNotMatch(body.innerHTML,/best|recommend|RTT 0 ms|data-survey-transport=/i);
 assert.match(body.innerHTML,/disable the AWG cascade/i);assert.doesNotMatch(body.innerHTML,/9443|[а-яё]/i);
 assert.match(markup,/id="node-path"/);
 await changeTransport('b','awg');assert.match(confirmation,/address family/i);
 assert.equal(posts.length,0);
 for(const value of ['both','ipv6','ipv4']){
   family.value=value;const task=start.onclick();assert.equal(family.disabled,true);
   await new Promise(setImmediate);pending.pop()({done:true,isolated:true});await task;
   assert.deepEqual(posts.at(-1),{id:'b',family:value});assert.equal(family.disabled,false);
 }
 const diagnostics=[['ssh_unavailable',/SSH/,/SSH/],['components_unavailable',/компонент/i,/component/i],
   ['no_safe_probe',/безопасн/i,/safe/i],['node_changed',/изменил/i,/changed/i],['busy',/другая операция/i,/another operation/i]];
 for(locale of ['ru','en'])for(const [error_code,ru,en] of diagnostics){
   const before=plans.length;
   const view=openNodeSurvey('b','B','awg');
   pending.pop()({done:true,isolated:true,error_code,error:'PRIVATE <img>',best:'ws-tls',results:[
     {transport:'ws-tls',ok:true,rtt_ms:12},{transport:'tcp-reality',error:'PRIVATE <img>'}]});
   await view;
   assert.match(body.innerHTML,locale==='en'?en:ru);
   assert.doesNotMatch(body.innerHTML,/PRIVATE|img|лучший|best|data-survey-transport/);
   if(locale==='en')assert.doesNotMatch(body.innerHTML,/[а-яё]/i);
   assert.equal(plans.length,before);assert(!start.disabled);
 }
 const unknown=openNodeSurvey('b','B','awg');
 pending.pop()({done:true,isolated:true,error_code:'__proto__',error:'dial tcp PRIVATE'});await unknown;
 assert.doesNotMatch(body.innerHTML,/dial|PRIVATE|proto/);
 let response;
 const calls=[];
 fetch=async(url,o)=>{
   calls.push([url,o.method]);
   if(o.method!=='POST')return Response.json({isolated:true,done:true,results:[{transport:'awg',ok:true,rtt_ms:20}]});
   if(!response)throw Error('PRIVATE');
   return response;
 };
 for(response of [new Response('уже идёт сравнение транспортов\n',{status:409}),new Response('<html>PRIVATE</html>',{status:500}),
   Response.json({started:true,id:'other'}),Response.json({started:false,id:'b'}),new Response('<html>PRIVATE</html>'),
   new Response('нода не найдена',{status:404,headers:{'Content-Type':'text/html'}}),
   new Response(new ReadableStream({start(c){c.error(Error('PRIVATE'))}}),{status:404}),null]){
   calls.length=0;await Promise.all([start.onclick(),start.onclick()]);
   assert.deepEqual(calls,[['/api/nodes/survey','POST']]);assert(!timer);
   await path.refreshSurvey();
   assert.match(body.innerHTML,response?.status===409?/already running/i:/not confirmed/i);
   assert.doesNotMatch(body.innerHTML,/PRIVATE|html|RTT|data-survey-transport|[а-яё]/i);
   assert(!start.disabled&&!family.disabled&&protocol.hidden&&box.hidden);
 }
 const refusals=[
   [409,'неоднозначный адрес управления или неверный порт SSH',/адрес управления.*порт SSH/i,/management address.*SSH port/i],
   [409,'установка ноды не подтверждена',/установка ноды не подтверждена/i,/node installation.*not.*confirmed/i],
   [404,'нода не найдена',/нода не найдена/i,/node not found/i],
   [409,'на ноде уже идёт операция обслуживания',/обслуживани/i,/maintenance/i],
   [409,'сначала подтвердите результат миграции сайта или смены транспорта ноды',/подтвердите.*сайта.*транспорта/i,/confirm.*site.*transport/i],
   [409,'применение для этой ноды уже идёт — дождитесь завершения',/примен/i,/applying|being applied/i],
   [409,'уже идёт сравнение транспортов',/уже идёт сравнение/i,/already running/i],
   [409,'нода недоступна — сначала восстановите соединение',/нода недоступна/i,/node is unavailable/i],
   [400,'для сравнения необходим настроенный туннель',/настроенный туннель/i,/configure a tunnel/i],
   [400,'id обязателен',/идентификатор ноды/i,/node ID/i],
   [400,'Неизвестное семейство адресов',/семейство адресов/i,/address family/i],
   [409,'<html>PRIVATE</html>',/конфликт/i,/conflict/i],
   [409,'установка ноды не подтверждена PRIVATE',/конфликт/i,/conflict/i],
   [404,'<html>нода не найдена PRIVATE</html>',/запуск сравнения не подтверждён/i,/start not confirmed/i],
   [400,'нода не найдена',/запуск сравнения не подтверждён/i,/start not confirmed/i],
   [500,'установка ноды не подтверждена',/запуск сравнения не подтверждён/i,/start not confirmed/i]
 ];
 for(locale of ['ru','en'])for(const [status,text,ru,en] of refusals){
   response=new Response(text+'\n',{status});calls.length=0;
   await Promise.all([start.onclick(),start.onclick()]);await path.refreshSurvey();
   assert.deepEqual(calls,[['/api/nodes/survey','POST']]);assert(!timer);
   assert.match(body.innerHTML,locale==='en'?en:ru);assert.doesNotMatch(body.innerHTML,/PRIVATE|html|RTT|data-survey-transport/i);
   if(locale==='en')assert.doesNotMatch(body.innerHTML,/[а-яё]/i);
   assert(!start.disabled&&!family.disabled&&protocol.hidden&&box.hidden);
 }
})().catch(err=>{console.error(err);process.exitCode=1});`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestNodePathUI(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node unavailable")
	}
	html := nodeControlsHTML(t)
	for _, entry := range []string{"openNodeHub", "openNodeSurvey"} {
		if !strings.Contains(fnBody(html, "async function "+entry+"(", "\n}"), "initNodePath(id)") {
			t.Fatal("missing path control in " + entry)
		}
	}
	cmd := exec.Command("node", "-")
	cmd.Stdin = strings.NewReader(uiHintJS(t) + uiEscapingFunction(t) + `
const assert=require('node:assert/strict'),BASE='/panel',tr=(ru,en)=>en;
const root={},status={},select={options:['legacy','auto','optimal','ipv4','ipv6'].map(value=>({value}))},button={},protocol={};
const document={getElementById:id=>({'node-path':root,'path-status':status,'path-mode':select,'path-apply':button}[id]),querySelectorAll:()=>[protocol]};
let timer,confirm=false,posts=[],state={mode:'legacy',active:'legacy',transport:'awg',ipv4:{state:'ready',master:'m',node:'n'},ipv6:{state:'node_missing'}};
function askPanel(text){assert.match(text,/live port/);return confirm;}
function setTimeout(cb){timer=cb;}
async function fetch(url,opts){
 if(opts.method==='POST'){assert.equal(url,BASE+'/api/nodes/path');posts.push(JSON.parse(opts.body));state.running=true;return {ok:true,status:202};}
 assert.equal(url,BASE+'/api/nodes/path?id=a%2F%3F');return {ok:true,json:async()=>({...state})};
}
` + fnBody(html, "const surveyLabels=", "async function openNodeSurvey(") + `
(async()=>{
 await initNodePath('a/?');assert.equal(select.value,'legacy');assert.equal(posts.length,0);
 assert.deepEqual(select.options.map(o=>o.disabled),[false,false,false,false,true]);
 select.value='ipv4';select.onchange();await button.onclick();assert.equal(posts.length,0);
 confirm=true;await button.onclick();assert.deepEqual(posts,[{id:'a/?',mode:'ipv4'}]);assert(button.disabled&&protocol.disabled);
 state={...state,running:false,mode:'ipv4',active:'ipv4',ipv6:{state:'verified',master:'m',node:'n'}};
 await timer();assert.equal(select.value,'ipv4');assert(protocol.disabled);assert(!select.options[4].disabled);
 select.value='legacy';select.onchange();await button.onclick();assert.equal(posts[1].mode,'legacy');
 state={mode:'legacy',active:'legacy',error:'<img>'};await timer();assert(!protocol.disabled);assert.match(status.textContent,/<img>/);
 assert.deepEqual(select.options.map(o=>o.disabled),[false,true,true,true,true]);
 assert.match(nodePathControl(),/value="optimal">Optimal/);
 state={mode:'legacy',active:'legacy',transport:'awg',ipv6:{state:'verified',master:'m',node:'n'}};
 await initNodePath('a/?');select.value='optimal';select.onchange();await button.onclick();
 assert.deepEqual(posts[2],{id:'a/?',mode:'optimal'});
 state={...state,running:false,mode:'optimal',active:'ipv6'};await timer();
 assert.match(status.textContent,/Mode: Optimal/);assert(button.disabled&&protocol.disabled);
 state.quality={ipv4:{samples:20,success_pct:95,rtt_ms:32.5,mbps:101.2,updated:1700000000,isolated:true},ipv6:{samples:2,success_pct:0,isolated:false}};
 await initNodePath('a/?');assert.equal(posts.length,3);
 assert.match(status.textContent,/Last 20 probes/);
 assert.match(status.textContent,/IPv4[^\n]*20[^\n]*95%[^\n]*32.5 ms[^\n]*101.2 Mbps[^\n]*isolated/i);
 assert.match(status.textContent,/IPv6[^\n]*2[^\n]*0%[^\n]*live/i);
 state.quality={ipv4:{samples:2,rtt_ms:9000,success_pct:0}};await initNodePath('a/?');
 assert.doesNotMatch(status.textContent,/9000 ms/);
 state.quality={ipv4:{samples:0}};await initNodePath('a/?');
 assert.doesNotMatch(status.textContent,/NaN|undefined|0%|Mbps/);
 state.quality.ipv4.mbps=45;await initNodePath('a/?');
 assert.match(status.textContent,/IPv4: no probes · comparison: 45 Mbps/);
 assert.doesNotMatch(status.textContent,/live probe|0%/);
})().catch(err=>{console.error(err);process.exitCode=1});`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestNodeRouteOnAdd(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
let posted;
const expertMode=true,toast=()=>{};
async function fetch(url,opts){assert.equal(url,BASE+'/api/nodes/add');assert.equal(opts.method,'POST');posted=JSON.parse(opts.body);return {ok:false,text:async()=>''}}
openAddNode();
const field=html.match(/<select[^>]*name="path_mode"[^>]*>(.*?)<\/select>/s);
assert(field&&!field[0].includes('required'));
assert.deepEqual([...field[1].matchAll(/value="(.*?)"/g)].map(m=>m[1]),['legacy','auto','optimal','ipv4','ipv6']);
assert.match(field[1],/Оптимальный/);
(async()=>{
 for(const mode of [null,'legacy','auto','optimal','ipv4','ipv6']){
  await addNode({preventDefault(){},target:form().set('path_mode',mode)});
  assert.equal(posted.path_mode,mode||'legacy');
 }
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestPanelRussianDiagnostics(t *testing.T) {
	html := nodeControlsHTML(t)
	for _, raw := range []string{">Hologram<", ">Classic<", ">Priority<", ">Host<", ">sticky<", ">failover<", "${a.status}", "${n.health}", ">Benchmark<", ">Score<", ">Uptime<", "Default deny incoming", "Survey всех", "${c.msg}", "${c.name}</span>"} {
		if strings.Contains(html, raw) {
			t.Errorf("untranslated or unescaped UI: %s", raw)
		}
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node unavailable")
	}
	cmd := exec.Command("node", "-")
	cmd.Stdin = strings.NewReader(`
const assert=require('node:assert/strict');let locale='ru';
` + fnBody(html, "const checkLabels=", "async function nodeCheck(") + `
for(const [raw,expected] of Object.entries({backend:'Серверная часть',health:'Работоспособность',port:'Порт',tunnel:'Туннель',active:'Работает',yes:'Да','nginx camo':'Сайт прикрытия nginx'}))assert.equal(checkText(raw),expected);
assert.equal(checkText('SSH'),'SSH');assert.equal(checkText('unknown detail'),'unknown detail');
locale='en';assert.equal(checkText('active'),'active');assert.equal(checkText('Агент ноды'),'Node agent');
assert.equal(checkText('Нет ответа через тестовый транспорт'),'No response over the test transport');`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

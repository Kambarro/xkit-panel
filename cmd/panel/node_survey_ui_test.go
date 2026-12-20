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
	if len(re.FindAllString(hub, -1)) != 1 || !strings.Contains(hub, `onclick="testTunnel(`) {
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
	script := fnBody(html, "const checkLabels=", "async function nodeCheck(") + fnBody(html, "function pollNodeApply(", "async function openNodeTunnelEdit(")
	cmd := exec.Command("node", "-")
	cmd.Stdin = strings.NewReader(`
const assert=require('node:assert/strict');
let locale='ru', body, start, family, addresses, markup, requests=[], pending=[], timer, confirmation;
const BASE='', tr=(ru,en)=>locale==='en'?en:ru;
const document={getElementById:id=>({'sv-body':body,'sv-start':start,'sv-family':family,'sv-addresses':addresses}[id])};
function modal(html){markup=html;body={};start={};family={value:'both'};addresses={};}
function askPanel(text){confirmation=text;return false;}
const lookups=[], posts=[];
function fetch(url,opts){
 if(url.includes('address-families'))return new Promise(resolve=>lookups.push({url,send:data=>resolve({ok:true,json:async()=>data})}));
 if(opts?.method==='POST'){posts.push(JSON.parse(opts.body));return Promise.resolve({ok:true});}
 requests.push(url);return new Promise(resolve=>pending.push(d=>resolve({ok:true,json:async()=>d})));}
function setTimeout(cb){timer=cb;return 1;}
function clearTimeout(){timer=null;}
function escHtml(v){return String(v).replaceAll('<','&lt;');}
` + script + `
(async()=>{
 const old=openNodeSurvey('a/?','old','');
 const fresh=openNodeSurvey('b',"O'Neil <img>",'');
 assert(!markup.includes('<img>'));
 assert.match(markup,/16 МиБ/);
 assert.match(markup,/80 МиБ/);assert.match(markup,/160 МиБ/);
 assert.match(markup,/value="both" selected/);
 assert.equal(lookups[0].url,'/api/nodes/address-families?id=a%2F%3F');
 lookups[1].send({ipv4:{master:'192.0.2.1',node:'<img>',state:'ready'},ipv6:{state:'node_missing'}});
 pending.pop()({isolated:true,done:true,results:[{transport:'awg',skipped:true,error:'нет <img>'},{transport:'ws-tls',ok:true}]});
 await fresh;
 lookups[0].send({ipv4:{master:'stale',state:'verified'}});
 await new Promise(setImmediate);
 assert.match(addresses.innerHTML,/192.0.2.1/);assert.match(addresses.innerHTML,/не проверен/);
 assert.match(addresses.innerHTML,/нет адреса у ноды/i);assert.doesNotMatch(addresses.innerHTML,/stale|<img>/);
 pending.pop()({running:true,progress:'1/4'});await old;
 assert(!timer);assert.match(body.innerHTML,/Пропущено/);assert.match(body.innerHTML,/нет &lt;img>/);
 assert.doesNotMatch(body.innerHTML,/восстанов|<img>/i);
 assert.equal((body.innerHTML.match(/Применить/g)||[]).length,1);
 await changeTransport('b','awg');assert.match(confirmation,/обрыв/i);
 await changeTransport('b','ws-tls');assert.match(confirmation,/обрыв/i);assert.equal(requests.length,2);
 const legacy=openNodeSurvey('b','B','');pending.pop()({done:true,restored:true});await legacy;
 assert.match(body.innerHTML,/Старый отчёт/);
 locale='en';const english=openNodeSurvey('b','B','');pending.pop()({isolated:true,done:true,error:'Нет доступной пары адресов мастера и ноды',results:[{family:'ipv6',transport:'awg',skipped:true,error:'Нет проверяемой пары адресов'}]});await english;
 assert.doesNotMatch(body.innerHTML,/[а-яё]/i);
 assert.match(body.innerHTML,/Skipped/);assert.doesNotMatch(body.innerHTML,/restore/i);
 const ready=openNodeSurvey('b','B','ws-tls');pending.pop()({isolated:true,done:true,best:'awg',results:[{transport:'awg',ok:true,rtt_ms:20,download_mbps:25}]});await ready;
 assert.match(body.innerHTML,/data-survey-transport="awg"/);assert.match(body.innerHTML,/25.0 Mbps/);assert.match(body.innerHTML,/best/);
 const dual=openNodeSurvey('b','B','awg');
 const results=['ipv4','ipv6'].flatMap(family=>['awg','tcp-reality','xhttp-reality','ws-tls','hysteria2'].map(transport=>({family,transport,ok:true})));
 pending.pop()({done:true,isolated:true,results,best:'awg',best_family:'ipv6'});await dual;
 assert.equal(body.innerHTML.match(/ · best/g)?.length,1);
 assert.equal(body.innerHTML.match(/data-survey-transport=/g)?.length,5);
 const rows=body.innerHTML.split('data-survey-family=').slice(1);assert.equal(rows.length,10);
 assert.match(rows[5],/^"ipv6".*AWG.*best/s);
 for(const row of rows.slice(5))assert.doesNotMatch(row,/data-survey-transport=/);
 assert.doesNotMatch(body.innerHTML,/diagnostic only/i);
 assert.match(body.innerHTML,/recommendation/i);
 assert.match(markup,/id="node-path"/);
 await changeTransport('b','awg');assert.match(confirmation,/address family/i);
 assert.equal(posts.length,0);
 for(const value of ['both','ipv6','ipv4']){
   family.value=value;const task=start.onclick();assert.equal(family.disabled,true);
   await new Promise(setImmediate);pending.pop()({done:true,isolated:true});await task;
   assert.deepEqual(posts.at(-1),{id:'b',family:value});assert.equal(family.disabled,false);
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
	cmd.Stdin = strings.NewReader(`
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
	html := nodeControlsHTML(t)
	runUIJavaScript(t, `const assert=require('node:assert/strict'),BASE='',tr=(ru,en)=>ru,locale='ru';
let html,posted;
const modal=x=>html=x,hint=()=>'',setTimeout=()=>{},normalizeCountry=x=>x,toast=()=>{};
class FormData{constructor(target){return target}}
async function fetch(url,opts){assert.equal(url,'/api/nodes/add');assert.equal(opts.method,'POST');posted=JSON.parse(opts.body);return {ok:false,text:async()=>''}}
`+fnBody(html, "function pathModeOptions(", "function nodePathControl(")+fnBody(html, "function nodeTunnelOptions(", "function genPassword(")+`openAddNode();
const field=html.match(/<select[^>]*name="path_mode"[^>]*>(.*?)<\/select>/s);
assert(field&&!field[0].includes('required'));
assert.deepEqual([...field[1].matchAll(/value="(.*?)"/g)].map(m=>m[1]),['legacy','auto','optimal','ipv4','ipv6']);
assert.match(field[1],/Оптимальный/);
(async()=>{
 for(const mode of [null,'legacy','auto','optimal','ipv4','ipv6']){
  await addNode({preventDefault(){},target:new Map([['country','DE'],['path_mode',mode]])});
  assert.equal(posted.path_mode||'legacy',mode||'legacy');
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

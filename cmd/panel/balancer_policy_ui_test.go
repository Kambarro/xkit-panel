package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestExpertBalancerPolicy(t *testing.T) {
	html := nodeControlsHTML(t)
	bal := fnBody(html, `<section id="bal"`, `</section>`)
	policy := fnBody(bal, `id="bal-policy"`, `</fieldset>`)
	if !strings.Contains(policy, `name="select_by_quality"`) || strings.Count(policy, "<details") != 3 || strings.Contains(policy, "<details open") || strings.Index(bal, `id="bal-policy"`) < strings.Index(bal, `id="assign-cards"`) || !strings.Contains(bal, `data-expert style="display:none"`) || !strings.Contains(policy, "recommendBalancerSettings()") {
		t.Fatal("expected three collapsed expert groups below assignments")
	}
	moved := map[string]string{"enforce_sec": "server", "notify_cooldown_min": "bot", "alert_pct": "bot", "node_alert_pct": "bot", "ip_control": "clients", "ip_window_sec": "clients"}
	for key := range store.BalancerLimits() {
		if moved[key] == "" && strings.Count(policy, `name="`+key+`"`) != 1 {
			t.Errorf("missing or duplicate %s", key)
		}
	}
	for key, group := range moved {
		field := `name="` + key + `"`
		section := fnBody(html, `id="bal-`+group+`-fields"`, `</fieldset>`)
		if strings.Count(html, field) != 1 || !strings.Contains(section, field) || !detailsHasExpert(html, field) {
			t.Errorf("%s should be expert-only in %s", key, group)
		}
	}
	if strings.Contains(html, "Max clients before") || !strings.Contains(html, "Расчётная ёмкость") {
		t.Fatal("capacity is not a hard limit")
	}
}

func policyJS(t *testing.T, checks string) {
	t.Helper()
	defaults, _ := json.Marshal(store.DefaultBalancerSettings())
	recommended, _ := json.Marshal(store.RecommendedBalancerSettings())
	limits, _ := json.Marshal(store.BalancerLimits())
	runUIJavaScript(t, `const window={addEventListener(key,handler){this[key]=handler}};`+uiFunctionBetween(t, "async function mutationReceipt(", "async function doctorReport(")+uiFunctionBetween(t, "function translateBalancer(", "async function openClientCountry(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>en,BASE='',locale='en',expertMode=true;
 const data={...`+string(defaults)+`,ip_control:false,recommended:{...`+string(recommended)+`,ip_control:true},limits:`+string(limits)+`};
 const ids={},posts=[],notices=[],toast=m=>notices.push(m),tick=()=>new Promise(r=>setImmediate(r));
 const document={getElementById:id=>ids[id]??={id,style:{},dataset:{}},querySelectorAll:()=>[]};
 const get=document.getElementById;

 function group(id,names){
   const fields=names.map(name=>{
     const input=get(name);Object.assign(input,{id:name,name,type:typeof data[name]==='boolean'?'checkbox':'number',blur(){return this.onblur?.()},checkValidity(){return this.value!==''&&+this.value>=this.min&&+this.value<=this.max}});
     Object.defineProperty(input,'valueAsNumber',{get(){return Number(this.value)}});return input;
   });
   Object.assign(get(id),{id,disabled:true,querySelectorAll:()=>fields});return fields;
 }
 const profile=['quality_gap','quality_confirmations','quality_window_hours','load_threshold','fails_to_down','probe_sec','reeval_sec','probe_timeout_sec','default_capacity','select_by_quality'];
 const fields=group('bal-fields',profile);group('bal-server-fields',['enforce_sec']);group('bal-bot-fields',['notify_cooldown_min','alert_pct','node_alert_pct']);group('bal-clients-fields',['ip_control','ip_window_sec']);
 ids['bal-ipwin']=get('ip_window_sec');
 const state=k=>get(k+'-status').dataset.state;
 function edit(name,v){let f=get(name);f.value=v;f.oninput()}
 let approve=false,asked=0,readFail=false;
 const askPanel=async()=>{asked++;return approve};
 async function fetch(url,o){
   assert.equal(url,'/api/balancer/settings');
   if(o?.method==='POST')return new Promise((resolve,reject)=>posts.push({body:JSON.parse(o.body),resolve,reject}));
   if(readFail)throw Error('offline');return Response.json(data);
 }
 async function reply(d){posts.at(-1).resolve(Response.json(d));await tick()}
 (async()=>{
   await loadBalancerSettings();assert.equal(typeof fields[0].oninput,'function','missing independent save');
 `+checks+`
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestBalancerAutosave(t *testing.T) {
	policyJS(t, `
 const key='probe_sec',f=get(key);edit(key,'');f.blur();assert.equal(posts.length,0);assert.equal(state(key),'error');
 edit(key,'21');assert.equal(posts.length,0);f.onkeydown({key:'Enter',preventDefault(){}});f.blur();await tick();
 assert.equal(posts.length,1);assert.deepEqual(posts[0].body,{probe_sec:21});assert.notEqual(state(key),'saved');
 edit(key,'22');edit('load_threshold','0.78');await reply({ok:true,settings:{probe_sec:21}});
 assert.notEqual(state(key),'saved');assert.equal(f.value,'22');f.blur();await tick();
 await reply({ok:true,settings:{probe_sec:23}});assert.equal(state(key),'error');assert.equal(f.value,'22');
 f.blur();await loadBalancerSettings();assert.equal(posts.length,2);assert.equal(f.value,'22');assert.equal(get('load_threshold').value,'0.78');
 get(key+'-retry').onclick();await tick();await reply({ok:true,settings:{probe_sec:22}});assert.equal(state(key),'saved');
 assert.equal(get(key+'-status').textContent,'✓');assert.equal(get('load_threshold').value,'0.78');assert.deepEqual(notices,[]);
 `)
}

func TestBalancerTruncatedReceipt(t *testing.T) {
	policyJS(t, `
 const key='probe_sec',f=get(key);let reads=0;
 const request=fetch;fetch=(url,o)=>{if(o.method!=='POST')reads++;return request(url,o)};
 const broken=()=>new Response('{"ok":',{headers:{'Content-Type':'application/json'}});
 for(const [response,value,saved,count] of [[broken(),21,true,1],[broken(),21,false,2],[Response.json({ok:false}),23,false,2],[Response.json({ok:false},{status:400}),24,false,2]]){
   const n=posts.length;edit(key,String(21+n));f.blur();await tick();data[key]=value;
   posts.at(-1).resolve(response);await tick();assert.equal(reads,count);assert.equal(posts.length,n+1);
   assert.equal(state(key),saved?'saved':'error');
 }
 `)
}

func TestBalancerRecommendedScope(t *testing.T) {
	policyJS(t, `
 await loadBalancerSettings('bal-server-fields');edit('enforce_sec','240');
 assert.equal(typeof recommendBalancerSettings,'function');
 await recommendBalancerSettings();assert.equal(asked,1);assert.equal(posts.length,0);
 approve=true;const change=recommendBalancerSettings();await tick();
 assert.equal(asked,2);assert.equal(posts.length,1);
 assert.deepEqual(posts[0].body,Object.fromEntries(profile.map(k=>[k,data.recommended[k]])));
 assert.notEqual(state('bal-recommend'),'saved');await reply({ok:true,settings:data.recommended});await change;
 assert.equal(state('bal-recommend'),'saved');assert.equal(get('select_by_quality').checked,true);
 assert.equal(get('enforce_sec').value,'240');assert.notEqual(state('enforce_sec'),'saved');
 await loadBalancerSettings();assert.notEqual(state('bal-recommend'),'saved','manual refresh must clear prior confirmation');
 edit('load_threshold','0.98');const failure=recommendBalancerSettings();await tick();
 await reply({ok:true,settings:{...data.recommended,probe_sec:199}});await failure;
 assert.equal(state('bal-recommend'),'error');assert.equal(get('load_threshold').value,'0.98');assert.deepEqual(notices,[]);
 `)
}

func TestNodeWarningGlobalField(t *testing.T) {
	policyJS(t, `
 await loadBalancerSettings('bal-bot-fields');
 edit('node_alert_pct','91');get('node_alert_pct').blur();await tick();
 assert.deepEqual(posts[0].body,{node_alert_pct:91});await reply({ok:true,settings:{node_alert_pct:91}});
 assert.equal(state('node_alert_pct'),'saved');assert.notEqual(state('alert_pct'),'saved');`)
}

func TestBalancerMovedFields(t *testing.T) {
	policyJS(t, `
 readFail=true;await loadBalancerSettings('bal-bot-fields');assert.equal(state('bal-bot-fields'),'error');readFail=false;
 await get('bal-bot-fields-retry').onclick();await loadBalancerSettings('bal-server-fields');
 for(const [key,value] of [['alert_pct',81],['notify_cooldown_min',9],['enforce_sec',140]]){
   edit(key,String(value));get(key).blur();await tick();assert.deepEqual(posts.at(-1).body,{[key]:value});
   await reply({ok:true,settings:{[key]:value}});assert.equal(state(key),'saved');
 }
 await loadBalancerSettings('bal-clients-fields');
 const control=get('ip_control'),win=get('bal-ip-window');assert.equal(win.hidden,true);assert.equal(control.checked,false);
 control.checked=true;control.onchange();await tick();assert.equal(win.hidden,true);assert.deepEqual(posts.at(-1).body,{ip_control:true});
 await reply({ok:false});assert.equal(state('ip_control'),'error');assert.equal(win.hidden,true);
 get('ip_control-retry').onclick();await tick();data.ip_control=true;posts.at(-1).reject(Error('lost'));await tick();
 assert.equal(posts.length,5);assert.equal(win.hidden,false);assert.equal(state('ip_control'),'saved');
 edit('ip_window_sec','300');get('ip_window_sec').blur();await tick();assert.deepEqual(posts.at(-1).body,{ip_window_sec:300});
 await reply({ok:false});assert.equal(state('ip_window_sec'),'error');
 control.checked=false;control.onchange();await tick();assert.deepEqual(posts.at(-1).body,{ip_control:false});
 await reply({ok:true,settings:{ip_control:false}});assert.equal(win.hidden,false);assert.equal(get('ip_window_sec').value,'300');assert.deepEqual(notices,[]);
 assert.equal(state('ip_window_sec'),'error');get('ip_window_sec-retry').onclick();await tick();
 await reply({ok:true,settings:{ip_window_sec:300}});assert.equal(win.hidden,true);
 `)
}

func TestBalancerIPWindowDraft(t *testing.T) {
	policyJS(t, `
 const group='bal-clients-fields',control=get('ip_control'),input=get('ip_window_sec'),win=get('bal-ip-window');
 document.querySelectorAll=()=>[control,input];
 const leaving=()=>{let blocked=false;window.beforeunload({preventDefault(){blocked=true}});return blocked};
 data.ip_control=true;await loadBalancerSettings(group);
 edit(input.name,'');input.blur();assert.equal(state(input.name),'error');
 control.checked=false;control.onchange();await tick();data.ip_control=false;
 await reply({ok:true,settings:{ip_control:false}});assert.equal(win.hidden,false);assert.ok(leaving());
 await loadBalancerSettings(group);assert.equal(win.hidden,false);assert.equal(input.value,'');assert.equal(state(input.name),'error');
 edit(input.name,'120');input.blur();await tick();assert.deepEqual(posts.map(p=>p.body),[{ip_control:false},{ip_window_sec:120}]);
 await reply({ok:true,settings:{ip_window_sec:120}});assert.equal(win.hidden,true);assert.ok(!leaving());
 `)
}

func TestBalancerDraftGuard(t *testing.T) {
	policyJS(t, `
 document.querySelectorAll=()=>fields;
 const leaving=()=>{let blocked=false;window.beforeunload?.({preventDefault(){blocked=true}});return blocked};
 assert.ok(!leaving());edit('probe_sec','29');assert.ok(leaving(),'unsaved input must not disappear on reload');
 get('probe_sec').blur();await tick();assert.ok(leaving());await reply({ok:false});assert.ok(leaving());
 get('probe_sec-retry').onclick();await tick();await reply({ok:true,settings:{probe_sec:29}});assert.ok(!leaving());
 `)
}

package main

import (
	"strings"
	"testing"
)

func TestDoctorMasterLanguage(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "const checkLabels={", "async function nodeCheck(id){")+`
 const assert=require('node:assert/strict');let locale='en';
 for(const line of [
  'Дополнительный сайт отвечает локально. Доступ из интернета не проверялся',
  'Сайт выбран, но не подтверждены настройки или работа входа',
  'Не подтверждён доступ к дополнительному сайту через UFW',
  'Сайт отвечает локально, но в UFW нет разрешения для его TCP-порта',
  'Старое правило XKIT разрешает TCP 8443. Проверьте, нужен ли дополнительный вход',
  'Сайт отвечает локально, но в UFW нет разрешения для TCP 8443','Штатная конфигурация nginx актуальна','Проверены сайт через Xray и ответ ядра']){
  locale='ru';assert.equal(checkText(line),line);locale='en';assert.doesNotMatch(checkText(line),/[а-яё]/iu);
 }
 `)
}

func TestDoctorMasterGuide(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		data, err := webFS.ReadFile("web/guide/" + lang + ".md")
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(data), "<!-- doctor -->")
		if strings.Contains(string(data), "Восстановить блокировки") || strings.Contains(string(data), "Restore bans") {
			t.Errorf("%s: obsolete ban action in guide", lang)
		}
		for topic, terms := range map[string][]string{
			"protocols": {"UDP", "Salamander", "TCP", "nginx", "HTTPS"},
			"firewall":  {"127.0.0.1:8443", "TCP 443", "UDP", "TGWeb", "SSH"},
		} {
			_, section, _ := strings.Cut(string(data), "<!-- "+topic+" -->")
			section, _, _ = strings.Cut(section, "\n### ")
			for _, term := range terms {
				if !strings.Contains(section, term) {
					t.Errorf("%s: %s guide lacks %q", lang, topic, term)
				}
			}
		}
		article, _, _ := strings.Cut(rest, "\n### ")
		terms := []string{"TCP 8443", "UDP", "UFW", "Fail2ban", "webroot", "Let's Encrypt", "staging", "HTTP-01", "certbot.timer", "hook", "nginx", "reload", "Xray", "ACME", "127.0.0.1:8081", "API", "/var/lib/xkit-tls/<id>/", ".xkit-panel-backup"}
		if lang == "ru" {
			terms = append(terms, "прежней миграции", "неоднозначн")
		} else {
			terms = append(terms, "earlier migration", "ambiguous")
		}
		for _, term := range terms {
			if !strings.Contains(article, term) {
				t.Errorf("%s: Doctor guide lacks %q", lang, term)
			}
		}
	}
}

func doctorMasterJS(t *testing.T) string {
	t.Helper()
	return uiEscapingFunction(t) + uiFunctionBetween(t, "function renderDoctorStrip()", "function toggleDoctorDetails()") +
		uiFunctionBetween(t, "async function doctorFix(", "async function doctorReport(") + `
 const assert=require('node:assert/strict'),BASE='/lab',doctorRepairs=new Set();
 let locale='ru',expertMode=true,lastDoctor,posts=0;
 const tr=(a,b)=>locale==='en'?b:a,checkText=String,applyExpert=()=>{},box={},document={getElementById:()=>box};
 const offer=id=>({id,name:'fixture',fix_label:'UNKNOWN',domain:'panel.example.org',fixable:true,status:'warn',key:'key1'});
 const render=c=>{lastDoctor={checks:[c]};renderDoctorDetails();return box.innerHTML};
 const click=c=>doctorFix(c.id,{dataset:{key:c.key}});
 `
}

func TestDoctorMasterBanMismatchUI(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 const askPanel=async()=>{throw Error('unexpected confirmation')},fetchWithTimeout=async()=>posts++,toast=()=>{};
 (async()=>{
  for(locale of ['ru','en']){
   const legacy=offer('f2b_bans');
   const row={id:'f2b',status:'warn',repair_hint:{code:'f2b_bans',ru:'Сверьте IPv4 и IPv6',en:'Check IPv4 and IPv6'}};
   lastDoctor={checks:[row,legacy]};renderDoctorDetails();
   assert.doesNotMatch(box.innerHTML,/doctorFix\(|Восстановить блокировки|Restore bans/);
   assert.match(box.innerHTML,locale==='ru'?/Сверьте IPv4 и IPv6/:/Check IPv4 and IPv6/);
   await click(legacy);assert.equal(posts,0);
  }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorMasterSiteScope(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 const askPanel=async()=>{throw Error('unexpected confirmation')},fetchWithTimeout=async()=>posts++,toast=()=>{};
 (async()=>{
 for(const id of ['camo_tcp','camo_tcp:','camo_tcp:0','camo_tcp:080','camo_tcp:65536','camo_tcp:123x','camo_legacy:8443']){
   const c=offer(id);assert.doesNotMatch(render(c),/doctorFix\(/);await click(c);
 }
 const c=offer('camo_tcp:9443');
 for(const change of [{status:'info'},{status:'unknown'},{fixable:false},{key:''}]){
   const row={...c,...change};assert.doesNotMatch(render(row),/doctorFix\(/);await click(row);
 }
 assert.equal(posts,0);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorMasterExpired(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 let now=1000000,questions=0,probes=0,notice='',expiry;
 Date.now=()=>now;
 const setTimeout=(fn,ms)=>{expiry={fn,ms};return 1},clearTimeout=()=>{};
 const askPanel=async()=>{questions++;return true},toast=text=>notice=text;
 const fetchWithTimeout=async()=>{posts++;return new Response('PRIVATE',{status:409})};
 const runDoctor=async()=>{probes++};
 (async()=>{
 const c=offer('camo_tcp:9443');
 lastDoctor={ts:now/1000,checks:[c]};renderDoctorDetails();
 assert.match(box.innerHTML,/doctorFix\(/);assert.equal(expiry.ms,300000);
 now+=300000;expiry.fn();assert.doesNotMatch(box.innerHTML,/doctorFix\(/);
 assert.match(box.innerHTML,/устарел/);await click(c);assert.equal(questions,0);assert.equal(posts,0);
 lastDoctor.ts=now/1000;renderDoctorDetails();await click(c);
 assert.equal(posts,1);assert.equal(probes,1);assert.match(notice,/не запущен/);assert.doesNotMatch(notice,/PRIVATE|события/);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorMasterOfferChanges(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 let change,questions=0;
 const askPanel=async()=>{questions++;Object.assign(lastDoctor.checks[0],change);return true};
 const fetchWithTimeout=async()=>posts++,runDoctor=async()=>{},toast=()=>{};
 (async()=>{
 for(change of [{key:'key2'},{domain:'other.example.org'},{status:'ok'},{fixable:false},{repairable:true},{node_id:'edge'}]){
   const c=offer('cert_renewal');render(c);await click(c);assert.equal(posts,0,JSON.stringify(change));
 }
 assert.equal(questions,6);
 const c=offer('camo_tcp:9443');render(c);await click({...c,key:'old'});expertMode=false;await click(c);
 assert.equal(questions,6);assert.equal(posts,0);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorMasterVerification(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+uiFunctionBetween(t, "async function confirmedApplyResult(", "async function openNodeHub(")+`
 let mode,notice,now=0,polls=0,probes=0,body;
 Date.now=()=>now;const setTimeout=(fn,ms)=>{now+=ms;fn()};
 const toast=(text,ok=true)=>notice={text,ok},askPanel=async()=>{lastDoctor.checks=lastDoctor.checks.map(c=>({...c}));return true};
 const fetchWithTimeout=async(url,opt)=>{
   posts++;body=[url,opt.method,JSON.parse(opt.body)];
   if(mode==='refused')return new Response('PRIVATE',{status:409});
   if(mode==='badAck')return Response.json({status:'pending',id:'@doctor',job_id:'job'},{status:200});
   if(mode==='html')return new Response('PRIVATE',{status:202,headers:{'Content-Type':'text/html'}});
   return Response.json({status:'pending',id:'@doctor',job_id:'job'},{status:202});
 };
 const fetch=async(url,opt)=>{
   polls++;assert.equal(url,BASE+'/api/nodes/apply-status?id=%40doctor&job_id=job');assert.equal(opt.cache,'no-store');
   if(mode==='pollError')return new Response('PRIVATE',{status:409});
   const wait=mode==='timeout'||mode==='slow'&&now<478000;
   return Response.json({id:'@doctor',kind:'doctor',job_id:mode==='stale'?'other':'job',status:wait?'pending':'applied',done:!wait&&mode!=='early'});
 };
 const runDoctor=async()=>{
   probes++;const c=lastDoctor.checks[0];
   const id=c.id;
   const good={id,status:'ok',domain:c.domain};
   if(mode==='missing')return;
   if(mode==='conflict')return {checks:[good,{id:c.id,status:'warn'}]};
   if(mode==='wrong')good.id=id.startsWith('camo_tcp:')?'camo_tcp:8443':id.split('_')[0]+'_other';
   if(mode==='node')good.node_id='edge';
   if(mode==='domain')good.domain='other.example.org';
   return {checks:[good]};
 };
 (async()=>{
 for(const id of ['camo_tcp:9443','cert_renewal','nginx_config','nginx_response','xray_response']){
   for(mode of ['ok','html','stale','early','missing','conflict','wrong','node',...(id==='cert_renewal'?['domain','slow','timeout','refused','badAck','pollError']:[])]){
     posts=probes=polls=now=0;notice=null;const c=offer(id);render(c);await click(c);
     assert.equal(posts,1);assert.deepEqual(body,[BASE+'/api/doctor/fix','POST',{id,confirm:true,key:c.key}]);
     assert.equal(probes,1);assert.equal(doctorRepairs.size,0);
     assert.equal(notice.ok,mode==='ok'||mode==='slow',id+' '+mode);assert.doesNotMatch(notice.text,/PRIVATE/);
     if(mode==='timeout')assert.equal(now,480000);
     if(mode==='refused'||mode==='badAck')assert.equal(polls,0);
     if(mode==='refused')assert.match(notice.text,/не запущен/);
     if(mode==='pollError')assert.doesNotMatch(notice.text,/не запущен/);
     if(id==='camo_tcp:9443'&&mode==='ok')assert.match(notice.text,/извне/);
   }
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorMasterOffers(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 let question;const askPanel=async q=>{question=q;return false},fetchWithTimeout=async()=>posts++;
 (async()=>{
 for(const [id,ru,en] of [
   ['camo_tcp:9443',/публично.*TCP 9443.*UFW.*nginx.*reload.*UDP.*извне/is,/public.*TCP 9443.*UFW.*reload nginx.*UDP.*outside/is],
   ['cert_renewal',/panel\.example\.org.*резерв.*staging.*сертификата.*ключа/is,/panel\.example\.org.*backup.*staging.*live certificate.*key/is],
   ['nginx_config',/распознанн.*устаревш.*резерв.*reload/is,/recognized.*outdated.*backup.*reload/is],
   ['nginx_response',/nginx.*не отвеча.*недоступ/is,/nginx.*not respond.*unavailable/is],
   ['xray_response',/Xray.*не отвеча.*подключения.*прерв/is,/Xray.*not respond.*connections.*drop/is]]){
   const c=offer(id);
   for(locale of ['ru','en']){
     const html=render(c);assert.match(html,/data-expert[^>]*doctorFix\(/);assert.doesNotMatch(html,/UNKNOWN/);
     assert.equal(html.includes(c.domain),id==='cert_renewal');
     assert.doesNotMatch(html,/Повторите проверку и проверьте события|Check again and review events/);
     question='';await click(c);assert.match(question,locale==='ru'?ru:en,id);
     if(locale==='en')assert.doesNotMatch(question,/[а-яё]/iu);
   }
   for(const change of [{repairable:true},{fixable:false},{key:''},{key:' '},{status:'ok'},{node_id:'n'},{node_id:'n',code:'xray'},{id:'unknown',code:id},...(id==='cert_renewal'?[{domain:''},{domain:'<script>'}]:[])]){
     const bad={...c,...change};assert.doesNotMatch(render(bad),/doctorFix\(|<script>|data-noexpert/);
     question='';await click(bad);assert.equal(question,'');
   }
 }
 assert.equal(posts,0);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

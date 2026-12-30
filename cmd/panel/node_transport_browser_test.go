package main

import (
	"bytes"
	"context"
	"html/template"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run in a private network namespace with Playwright and XKIT_UI_CHROMIUM.
// Every request is intercepted, including the initial navigation.
func TestTransportBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("set XKIT_UI_CHROMIUM to a Chromium executable")
	}
	var buf bytes.Buffer
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	if err := tmpl.Execute(&buf, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
 const {chromium}=require('playwright'),assert=require('node:assert/strict');
 const html=require('fs').readFileSync(0,'utf8');
 (async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 const page=await browser.newPage({viewport:{width:320,height:820},serviceWorkers:'block',reducedMotion:'reduce'});
 page.setDefaultTimeout(6500);
 const errors=[],posts=[],plans=[],polls=[],checks=[];
 let release,planReads=0,peak=0,original=443,surveyReply,surveyReads=0;
 page.on('pageerror',e=>errors.push(e.message));
 const node={id:'n/?',name:'Lab',enabled:true,health:'alive',tunnel:'hysteria2',xray_tunnel:'hysteria2',country:'DE',latency_ms:17,ssh_status:'unavailable',ssh_checked_at:Math.floor(Date.now()/1000)-30};
 const job={id:node.id,job_id:'j/?',kind:'transport'};
 const fixture=k=>({nodes:[node],dashboard:{nodes:[node]},'settings?key=expert_mode':{value:'1'},'setup-status':{complete:true},
   'nodes/path':{mode:'legacy',active:'legacy',transport:node.tunnel},'nodes/awg-cascade':{id:node.id,running:false},
   'countries/reference':[],rental:{id:node.id,kind:'node',expiry:0},'nodes/quality/all':{nodes:[]}}[k]||{});
 await page.route('**/*',async route=>{
   const req=route.request(),u=new URL(req.url()),q=u.searchParams,k=u.pathname.replace('/lab/api/','');
   if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
   const send=(json,status=200)=>route.fulfill({status,json});
   if(req.method()!=='GET'){
     posts.push([k,req.postDataJSON()]);
     if(k==='nodes/survey')return surveyReply?route.fulfill(surveyReply):route.abort();
     return send({...job,status:'pending'},202);
   }
   if(k==='panel-snapshot')return send({results:q.getAll('read').map(x=>({status:200,body:fixture(x)}))});
   if(k==='nodes/check'){
     checks.push([q.get('id'),q.get('full')]);
     const ok=node.ssh_status!=='available';
     const ssh={ssh_status:ok?'available':'unavailable',ssh_checked_at:Math.floor(Date.now()/1000)};
     Object.assign(node,ssh); // The next list read returns the latest SSH observation, not a new VPN result.
     return send({id:node.id,full:true,healthy:ok,passed:ok?2:1,total:2,...ssh,
       checks:[{name:'SSH доступ',ok,detail:ok?'OK':'SSH недоступен'},{name:'Туннель',ok:true,detail:'OK'}]});
   }
   if(k==='nodes/survey')surveyReads++;
   if(k==='nodes/survey')return send({done:true,isolated:true,best:'tcp-reality',best_family:'ipv4',results:[
      {transport:'tcp-reality',ok:true,rtt_ms:3,family:'ipv4'},{transport:'tcp-reality',ok:true,rtt_ms:2,family:'ipv6'},
      {transport:'hysteria2',ok:true,rtt_ms:1},{transport:'awg',ok:true,rtt_ms:6},{transport:'ws-tls',ok:true,rtt_ms:4}]});
   if(k==='nodes/transport/plan'){
     const id=q.get('id'),transport=q.get('transport'),port=Number(q.get('port')||443),conflict=port===443,original_port=original;
     plans.push([id,transport,q.get('port')]);
     peak=Math.max(peak,++planReads);
     if(port===9011)await new Promise(r=>release=r);
     if(port===9013||port===9014){
       await send({id,transport,port,original_port,conflict:true,applicable:false,shared_443:false,revision:'',suggested_port:9443,
         reason:port===9013?'нет действующего сертификата выбранного домена':'PRIVATE <img src=x>'});
       planReads--;return;
     }
     await send({id,transport,port,original_port,conflict,applicable:!conflict,shared_443:transport==='tcp-reality',suggested_port:conflict?9443:0,revision:'r'+original_port+'-'+port,reason:conflict?'HTTPS <busy>':''});
     planReads--;return;
   }
   if(k==='nodes/apply-status'){
     polls.push([q.get('id'),q.get('job_id')]);return send({...job,done:true,status:'applied',transport:'tcp-reality',port:9443});
   }
   return send(fixture(k==='settings'?k+u.search:k));
 });
 await page.goto('http://127.0.0.1/lab/');await page.waitForFunction(()=>expertMode);
 const fits=async selector=>assert(await page.evaluate(selector=>{
   const box=document.querySelector(selector);return document.documentElement.scrollWidth===innerWidth&&box.scrollWidth<=box.clientWidth;
 },selector),selector);
 await page.locator('#dash-nodes .dash-node').waitFor();
 assert.match(await page.locator('#dash-nodes').innerText(),/VPN: Доступен.*Сервер \(SSH\): Недоступен.*Проверка SSH: \d/s);
 for(const width of [1366,390,320]){await page.setViewportSize({width,height:820});await fits('#dash-nodes .dash-node')}
 await page.evaluate(id=>openNodeHub(id),node.id);
 const el=s=>page.locator(s),click=s=>el(s).click();
 // Child sheets must restore the live editor and not reconstruct its inputs.
 await el('#node-page').evaluate(e=>{window.originalPage=e;e.querySelector('[data-node-section=rental]').open=true});
 const quality='#node-page button[onclick^=openNodeQuality]';
 for(const action of ['close','escape','history']){
   await click(quality);await el('#nq-body').waitFor();
   if(action==='close')await click('#modal .sheet-close');
   else if(action==='escape')await page.keyboard.press('Escape');
   else await page.goBack();
   await el('#node-page [data-node-section=rental][open]').waitFor();
   assert(await el('#node-page').evaluate(e=>window.originalPage===e));
   assert(await el(quality).evaluate(e=>document.activeElement===e));
 }
 await click('[data-node-section=connection]>summary');
 await page.waitForFunction(()=>document.querySelector('#path-mode').disabled===false);
 assert.deepEqual(plans,[]);assert.deepEqual(posts,[]);
 await el('#ns-tunnel').selectOption('tcp-reality');
 await el('#nt-suggest').waitFor();
 assert.deepEqual(plans,[[node.id,'tcp-reality',null]],'selection must check the current port');
 assert.match(await el('#nt-suggest').innerText(),/9443/);
 assert(await el('#ns-protocol').isDisabled());assert(!await el('#nt-share').isChecked());
 assert(await page.evaluate(()=>document.querySelector('#modal>.card').scrollWidth<=document.querySelector('#modal>.card').clientWidth));
 await click('#nt-share');await click('#ns-protocol');assert.match(await el('#decision-message').innerText(),/HTTPS.*REALITY/);
 await click('.decision .cancel');assert.deepEqual(posts,[]);
 original=8543;
 await click('#nt-suggest');await page.waitForFunction(()=>!document.querySelector('#ns-protocol').disabled);
 assert.deepEqual(plans.at(-1),[node.id,'tcp-reality','9443']);
 assert.match(await el('#nt-info').innerText(),/изменился.*8543 → 9443/i);
 await click('#ns-protocol');assert.match(await el('#decision-message').innerText(),/изменился.*8543 → 9443/i);
 await click('.decision .accept');await el('#modal').waitFor({state:'detached',timeout:6500});
 assert.deepEqual(posts,[['nodes/transport',{id:node.id,transport:'tcp-reality',port:9443,revision:'r8543-9443',shared_443:false,confirm:true}]]);
 assert.deepEqual(polls,[[node.id,job.job_id]]);assert.equal(plans.length,2);
 await page.setViewportSize({width:390,height:850});
 original=443;node.health='degraded';node.latency_ms=9999;
 await page.evaluate(id=>{locale='en';document.documentElement.dataset.theme='light';return openNodeHub(id)},node.id);
 assert.match(await el('.node-heading').innerText(),/VPN: Connection issue.*Server \(SSH\): Unavailable.*SSH check: \d/s);
 await fits('#modal>.card');
 await click('[data-node-section=connection]>summary');
 await click('button[onclick^=openNodeSurvey]');
 await el('[data-survey-transport=ws-tls]').waitFor();
 assert.match(await el('#modal').innerText(),/VPN: Connection issue/i);
 assert.doesNotMatch(await el('#sv-body').innerText(),/best|рекомендуется|[а-яё]/i);
 assert.equal(peak,1);assert.deepEqual(plans.slice(2),[[node.id,'tcp-reality',null],[node.id,'ws-tls',null]]);
 await click('[data-survey-transport=tcp-reality]');assert.equal(plans.length,4);
 const type=async port=>{await el('#nt-port').fill(port);await el('#nt-port').press('Enter')};
 await type('65536');assert(await el('#ns-protocol').isDisabled());assert.equal(plans.length,4);
 const slow=page.waitForRequest(r=>r.url().endsWith('&port=9011'));await type('9011');await slow;
 original=8643;await type('9012');await page.waitForFunction(()=>!document.querySelector('#ns-protocol').disabled);
 const late=page.waitForResponse(r=>r.url().endsWith('&port=9011'));release();await late;
 assert.match(await el('#nt-info').innerText(),/changed.*8643 → 9012/i);
 await click('#ns-protocol');assert.match(await el('#decision-message').innerText(),/changed.*8643 → 9012/i);
 await click('.decision .cancel');assert.equal(await el('#nt-port').inputValue(),'9012');
 await click('#ns-protocol');await el('#decision-message').waitFor();
 original=8699;await el('#nt-port').evaluate(input=>input.onchange());
 await click('.decision .accept');assert.equal(posts.length,1,'an open confirmation cannot authorize a replacement plan');
 await click('#ns-protocol');assert.match(await el('#decision-message').innerText(),/changed.*8699 → 9012/i);
 await click('.decision .cancel');
 await click('[data-survey-transport=ws-tls]');await click('[data-survey-transport=tcp-reality]');
 await el('#nt-share').waitFor();assert.equal(await el('#nt-port').inputValue(),'9012','preserve typed port');
 original=8743;await click('#nt-share');await page.waitForFunction(()=>document.querySelector('#nt-port').value==='443');
 await el('#nt-share').waitFor();assert(!await el('#nt-share').isChecked());assert(await el('#ns-protocol').isDisabled());
 await click('#nt-share');await click('#ns-protocol');assert.match(await el('#decision-message').innerText(),/8743 → 443.*HTTPS/);
 await click('.decision .cancel');
 await click('#nt-share');assert(await el('#ns-protocol').isDisabled());
 await click('[data-survey-transport=awg]');assert.match(await el('#decision-message').innerText(),/AWG/);
 assert.doesNotMatch(await el('#decision-message').innerText(),/HTTPS/);
 await click('.decision .cancel');assert.equal(posts.length,1);
 await page.setViewportSize({width:1366,height:900});
 assert(await page.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
 assert.match(await el('#nt-info').innerText(),/HTTPS <busy>/);assert.equal(await el('#nt-info busy').count(),0);
 for(const [port,lang,expected] of [['9013','en',/valid certificate/i],['9014','en',/could not check|unavailable/i],['9013','ru',/действующего сертификата/i]]){
   await page.evaluate(lang=>locale=lang,lang);await type(port);await el('#nt-suggest').waitFor();
   assert.match(await el('#nt-info').innerText(),expected);assert.doesNotMatch(await el('#nt-plan').innerText(),/PRIVATE|9443/);
   assert(await el('#ns-protocol').isDisabled());assert(await el('#nt-share').isHidden());
   assert.equal(await el('#nt-plan').evaluate(box=>box.selection),null);
 }
 assert.equal(posts.length,1);
 await page.evaluate(()=>closeModal());
 await el('#node-page [data-node-section=connection][open]').waitFor();
 await click('#node-page .back');await el('#modal').waitFor({state:'detached'});
 Object.assign(node,{health:'down',probe_skip:'path_changed',probe_recovery:2});
 await page.evaluate(()=>show('nodes'));
 await el('#nodes-table tr').filter({hasText:'VPN: Недоступен'}).waitFor();
 assert.match(await el('#nodes-table').innerText(),/VPN: Недоступен.*2\/3.*маршрут изменился/s);
 await fits('#nodes-table');
 assert.match(await el('#nodes-table').innerText(),/Сервер \(SSH\): Недоступен/);
 for(const width of [390,320]){
   await page.setViewportSize({width,height:820});await fits('#nodes-cards');
   assert.match(await el('#nodes-cards').innerText(),/VPN: Недоступен.*2\/3.*маршрут изменился.*Сервер \(SSH\): Недоступен/s);
 }
 const expectedChecks=[];
 for(const [width,list,state,label] of [[1366,'#nodes-table','ok','Доступен'],[320,'#nodes-cards','warning','Недоступен']]){
   await page.setViewportSize({width,height:820});
   await click(list+' .node-link');
   await click('#node-check');await el('#nm-body[data-state='+state+']').waitFor();
   const status='Сервер (SSH): '+label;
   assert((await el('.node-heading').innerText()).includes(status));
   await click('#node-page .back');await el('#modal').waitFor({state:'detached'});
   await el(list+' [data-node-ssh]').filter({hasText:status}).waitFor();
   assert.match(await el(list).innerText(),/VPN: Недоступен.*2\/3.*маршрут изменился/s);
   assert.equal(await el('#nodes-table [data-node-ssh],#nodes-cards [data-node-ssh]').filter({hasText:status}).count(),2);
   const cached=await page.evaluate(id=>window.__nodesCache.find(n=>n.id===id),node.id);
   assert.equal(cached.ssh_status,node.ssh_status);assert.equal(cached.ssh_checked_at,node.ssh_checked_at);
   expectedChecks.push([node.id,'1']);assert.deepEqual(checks,expectedChecks);assert.equal(posts.length,1);
 }
 await click('#nodes-cards .node-link');
 assert.match(await el('.node-heading').innerText(),/VPN: Недоступен.*2\/3.*маршрут изменился.*Сервер \(SSH\): Недоступен/s);
 await el('#ns-note').evaluate(e=>{e.value='черновик';e.dispatchEvent(new Event('input',{bubbles:true}))});
 await click('#node-check');await el('#nm-body[data-state=ok]').waitFor();
 expectedChecks.push([node.id,'1']);assert.deepEqual(checks,expectedChecks);assert.equal(posts.length,1);
 assert.equal(await el('#ns-note').inputValue(),'черновик');
 assert.match(await el('.node-heading').innerText(),/VPN: Недоступен.*2\/3.*маршрут изменился.*Сервер \(SSH\): Доступен/s);
 assert.equal(await el('#nm-body .node-probe').count(),2);
 for(const width of [1366,390,320]){await page.setViewportSize({width,height:820});await fits('#modal>.card')}
 await el('#ns-note').evaluate(e=>{e.value='';e.dispatchEvent(new Event('input'));e.dispatchEvent(new Event('blur'))});
 await page.evaluate(()=>{
   const now=Date.now;Date.now=()=>now()+3601000;
   try{expireNodeSSH()}finally{Date.now=now}
 });
 assert.match(await el('.node-heading').innerText(),/Сервер \(SSH\): Неизвестно.*Проверка SSH: \d/s);
 await click('[data-node-section=connection]>summary');await click('button[onclick^=openNodeSurvey]');
 await el('[data-survey-transport=ws-tls]').waitFor();
 assert.match(await el('#modal').innerText(),/сравнение можно запустить.*SSH/i);
 assert.match(await el('#sv-body').innerText(),/RTT/);
 const reads=surveyReads;
 for(const [lang,status,text,expected] of [
   ['ru',409,'уже идёт сравнение транспортов',/уже идёт сравнение/i],
   ['ru',404,'нода не найдена',/нода не найдена/i],
   ['ru',409,'установка ноды не подтверждена',/установка ноды не подтверждена/i],
   ['en',409,'неоднозначный адрес управления или неверный порт SSH',/management address.*SSH port/i],
   ['en',404,'нода не найдена',/node not found/i],
   ['en',200,'<html>PRIVATE</html>',/start not confirmed/i],
   ['ru',0,'',/запуск сравнения не подтверждён/i]
 ]){
   await page.evaluate(lang=>locale=lang,lang);
   surveyReply=status?{status,contentType:status===200?'text/html':'text/plain',body:text+'\n'}:null;
   const before=posts.length;
   await click('#sv-start');await page.waitForFunction(()=>!document.querySelector('#sv-start').disabled);
   const message=await el('#sv-body').innerText();assert.match(message,expected);
   assert.doesNotMatch(message,/RTT|PRIVATE|html/i);assert.equal(await el('[data-survey-transport]').count(),0);
   assert.deepEqual(posts.slice(before),[['nodes/survey',{id:node.id,family:'both'}]]);assert.equal(surveyReads,reads);
 }
 assert.deepEqual(errors,[]);
 } finally {await browser.close()}
 })().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = strings.NewReader(buf.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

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

// Run in a private network namespace. The policy endpoint is a contract fixture.
func TestExitDNSEditorBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("requires XKIT_UI_CHROMIUM")
	}
	var buf bytes.Buffer
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	if err := tmpl.Execute(&buf, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
 const {chromium}=require('playwright'),assert=require('node:assert/strict');
 const html=require('fs').readFileSync(0,'utf8');
 (async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 const p=await browser.newPage({viewport:{width:320,height:820},serviceWorkers:'block',reducedMotion:'reduce'});
 p.setDefaultTimeout(5000);
 const errors=[],calls=[],urls=[],logs=[];
 p.on('pageerror',e=>errors.push(e.message));p.on('console',m=>logs.push(m.text()));
 const node={id:'n/?',name:'Lab',enabled:true,health:'alive',tunnel:'tcp-reality',country:'DE'};
 const fixture=k=>({nodes:[node],dashboard:{nodes:[node]},'settings?key=expert_mode':{value:''},'setup-status':{complete:true},
   'nodes/path':{mode:'legacy',active:'legacy',transport:node.tunnel},'nodes/awg-cascade':{id:node.id,running:false},
   'countries/reference':[],rental:{id:node.id,kind:'node',expiry:0},'nodes/quality/all':{nodes:[]}}[k]||{});
 const plain={id:node.id,name:node.name,enabled:true,awg:false,applied:[],override:[],pending:false};
 const awg={...plain,id:'a',name:'<b>AWG</b>',awg:true};
 const status={state:'ready',master:[],common:['9.9.9.9'],pending:false,nodes:[plain,awg,{...plain,id:'off',enabled:false}]};
 const token='only-in-json-fixture',defaults=['1.1.1.1','8.8.8.8'];
 let preview,reply,apply,result,reconcile;
 await p.route('**/*',async r=>{
  const req=r.request(),u=new URL(req.url()),k=u.pathname.replace('/lab/api/','');urls.push(req.url());
  if(u.pathname==='/lab/')return r.fulfill({contentType:'text/html',body:html});
  if(k==='panel-snapshot')return r.fulfill({json:{results:u.searchParams.getAll('read').map(x=>({status:200,body:fixture(x)}))}});
  if(k==='nodes/dns-path')return r.fulfill({json:{state:'ready',entries:[{ip:'2001:db8::1',verified_at:100,expires_at:130}]}});
  if(k!=='server/dns/policy')return r.fulfill({json:fixture(k==='settings'?k+u.search:k)});
  if(req.method()!=='POST'||u.search||req.headers()['content-type']!=='application/json')errors.push('invalid request');
  const b=req.postDataJSON();calls.push(b);
  if(b.action==='status')return r.fulfill({json:status});
  if(b.action==='preview'){
   if(reply)return reply(r);
   const {scope,id}=b;
   const list=b.inherit?status.common:b.servers;
   preview={state:'preview',token,scope,id,restart:['master','node'].includes(scope),previous:scope==='common'?status.common:scope==='awg'?(awg.applied.length?awg.applied:['1.1.1.1']):defaults,proposed:list.length||scope==='common'?list:scope==='awg'?['1.1.1.1']:defaults};
   return r.fulfill({json:preview});
  }
  if(b.action==='apply')return apply?apply(r):r.fulfill({status:202,json:{state:'running',token}});
  if(b.action==='result')return result(r);
  if(b.action==='reconcile'){
   if(reconcile)return reconcile(r);
   (b.id?plain:status).pending=false;return r.fulfill({json:{state:'reconciled',scope:b.scope,id:b.id,reverted:!b.id}});
  }
  errors.push('unknown action');return r.abort();
 });
 const el=s=>p.locator(s),click=s=>el(s).click(),form=el('#exit-dns'),out=el('#exit-dns-msg'),question=el('#decision-message');
 const target=v=>el('#exit-dns-target').selectOption(v),mode=v=>el('#exit-dns-mode').selectOption(v);
 const servers=el('#exit-dns-servers'),check=()=>click('#exit-dns-preview'),confirm=()=>click('dialog.decision .accept');
 const fits=async()=>assert(await form.evaluate(e=>document.documentElement.scrollWidth===innerWidth&&e.scrollWidth<=e.clientWidth));
 await p.goto('https://panel.invalid/lab/');await p.evaluate(()=>show('settings'));
 await click('[data-group=server-dns] > summary');assert.deepEqual(calls,[]);
 assert.equal(await form.count(),1,'one shared exit DNS editor');
 await click('#exit-dns-load');await el('#exit-dns-target').waitFor();await fits();
 assert.deepEqual(calls,[{action:'status'}]);assert.match(await form.innerText(),/1\.1\.1\.1.*8\.8\.8\.8/);
 await target('common');await mode('custom');await servers.fill('tcp://9.9.9.9\nhttps://1.1.1.1/dns-query\n8.8.8.8');
 await check();await question.waitFor();assert.match(await question.innerText(),/шаблон/i);assert.match(await question.innerText(),/9\.9\.9\.9.*→.*tcp:\/\/9\.9\.9\.9/s);
 assert.deepEqual(calls.at(-1),{action:'preview',scope:'common',id:'',servers:['tcp://9.9.9.9','https://1.1.1.1/dns-query','8.8.8.8'],inherit:false});
 await p.keyboard.press('Escape');await question.waitFor({state:'detached'});assert.equal(calls.length,2);
 result=r=>{status.common=preview.proposed;return r.fulfill({json:{scope:'common',id:'',state:'applied',token}})};
 await check();await confirm();await out.getByText(/Шаблон сохранён/).waitFor();
 assert.deepEqual(calls.slice(2).map(b=>b.action),['preview','apply','result','status']);
 assert.deepEqual(calls[3],{action:'apply',token,confirm:true});assert.deepEqual(calls[4],{action:'result',token});
 assert.equal(await form.locator('b').count(),0);await fits();
 await target('node:off');assert(!await el('#exit-dns-preview').isVisible());
 await target('node:a');const before=calls.length;
 await check();await out.getByText(/IPv4/).waitFor();assert.equal(calls.length,before,'incompatible template');
 await mode('custom');await form.getByText('Cloudflare',{exact:true}).click();assert.equal(await servers.inputValue(),'1.1.1.1\n1.0.0.1');
 for(const v of ['','tcp://1.1.1.1','1.1.1.1:53','127.0.0.1','2606:4700:4700::1111','1.1.1.1\n1.1.1.1','1.1.1.1\n8.8.8.8\n9.9.9.9\n1.0.0.1']){
   await servers.fill(v);await check();assert.equal(calls.length,before,'invalid AWG DNS');
 }
 await servers.fill('8.8.8.8\n1.1.1.1');await p.evaluate(()=>{locale='en';document.documentElement.dataset.theme='light';applyLang()});
 assert.doesNotMatch(await form.innerText(),/[а-яё]/i);await fits();
 apply=r=>r.abort();result=r=>r.abort();await check();await question.waitFor();assert.match(await question.innerText(),/AWG will not restart/);
 assert.deepEqual(calls.at(-1),{action:'preview',id:'a',scope:'awg',servers:['8.8.8.8','1.1.1.1'],inherit:false});
 assert(!await p.evaluate(t=>[document.documentElement.outerHTML,JSON.stringify(localStorage),JSON.stringify(sessionStorage),JSON.stringify(history.state)].join('').includes(t),token));
 await confirm();await el('#exit-dns-result').waitFor();assert(await el('#exit-dns-target').isDisabled());
 result=r=>{awg.applied=awg.override=preview.proposed;return r.fulfill({json:{scope:'awg',id:'a',state:'applied',token}})};
 await click('#exit-dns-result');await out.getByText(/DNS applied/).waitFor();
 assert.deepEqual(calls.slice(before).map(b=>b.action),['preview','apply','result','result','status']);
 apply=null;await target('node:'+node.id);assert.equal(await el('#exit-dns-mode').inputValue(),'inherit');
 await check();await question.waitFor();assert.match(await question.innerText(),/Lab.*Xray will restart.*Connections may drop/s);
 assert.deepEqual(calls.at(-1),{action:'preview',scope:'node',id:node.id,servers:[],inherit:true});
 let runs=0;result=r=>{plain.pending=++runs>1;return r.fulfill({json:{scope:'node',id:node.id,state:plain.pending?'unconfirmed':'running',token}})};
 await confirm();await el('#exit-dns-reconcile').waitFor();assert(!await el('#exit-dns-preview').isVisible());
 await click('#exit-dns-reconcile');await question.waitFor();assert.match(await question.innerText(),/Lab.*backup.*restart.*connections.*not be reapplied/is);
 await click('dialog.decision .cancel');await question.waitFor({state:'detached'});assert.equal(calls.at(-1).action,'status');
 for(const bad of [{scope:'master'},{id:'other'},{reverted:'false'},{reverted:null},{reverted:undefined}]){
   reconcile=r=>{plain.pending=false;return r.fulfill({json:{state:'reconciled',scope:'node',id:node.id,reverted:false,...bad}})};
   const start=calls.length;
   await click('#exit-dns-reconcile');await confirm();
   // The previous message can also be 'unconfirmed'. Wait for this readback
   // before altering the next status fixture, not just for repeated copy.
   await el('#exit-dns-reconcile').waitFor({state:'hidden'});
   await el('#exit-dns-preview:enabled').waitFor();await out.getByText(/unconfirmed/).waitFor();
   assert.deepEqual(calls.slice(start).map(c=>c.action),['reconcile','status']);
   assert.doesNotMatch(await out.innerText(),/Reconciled|restored/);plain.pending=true;await click('#exit-dns-load');await el('#exit-dns-reconcile:enabled').waitFor();
 }
 reconcile=null;await click('#exit-dns-reconcile');await confirm();
 await out.getByText(/Reconciled.*applied/).waitFor();assert.deepEqual(calls.at(-2),{action:'reconcile',scope:'node',id:node.id,confirm:true});
 await target('master');await mode('custom');const count=calls.length;
 for(const v of ['tcp://1.1.1.1:53','https://1.1.1.1:443/dns-query','https://dns.example/dns-query','10.1.1.1','::1','2606:4700:4700:0:0:0:0:1111','2606:4700:4700::ABCD','tcp://[2606:4700:4700:0:0:0:0:1111]','https://[2606:4700:4700::ABCD]/dns-query']){
   await servers.fill(v);await check();assert.equal(calls.length,count,'invalid Xray DNS');
 }
 await servers.fill('https://[2606:4700:4700::1111]/dns-query');
 result=r=>r.fulfill({json:{scope:'master',id:'',state:'applied',token}});
 await check();await question.waitFor();assert.match(await question.innerText(),/Master Xray.*restart/s);await confirm();
 await out.getByText(/unconfirmed/).waitFor();assert.doesNotMatch(await out.innerText(),/DNS applied/);assert.equal(calls.at(-1).action,'status');
 await mode('custom');await servers.fill('8.8.8.8');
 await check();await question.waitFor();const beforeStale=calls.length;
 await servers.evaluate(e=>e.value='1.1.1.1');await confirm();await out.getByText(/Refresh/).waitFor();assert.equal(calls.length,beforeStale);
 for(const [reason,en,ru] of [['verification_failed',/verify DNS or .*server/i,/Не удалось проверить DNS или связь с сервером/],['unsupported',/Unsupported/,/не поддерживается/],['unavailable',/unavailable/,/недоступна/]]){
   reply=r=>r.fulfill({status:409,json:{reason,error:'PRIVATE'}});
   await check();await out.getByText(en).waitFor();assert.equal(await servers.inputValue(),'1.1.1.1');
   await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await out.innerText(),ru);await p.evaluate(()=>{locale='en';applyLang()});
 }
 assert.doesNotMatch(await form.innerText(),/PRIVATE/);
 reply=null;await mode('default');
 result=r=>{status.pending=true;return r.fulfill({status:404,json:{}})};
 const lost=calls.length;await check();await question.waitFor();await confirm();await el('#exit-dns-reconcile').waitFor();
 assert.deepEqual(calls[lost],{action:'preview',scope:'master',id:'',servers:[],inherit:false});
 assert.deepEqual(calls.slice(lost).map(b=>b.action),['preview','apply','result','status']);
 await click('#exit-dns-reconcile');await confirm();await out.getByText(/Reconciled.*restored/).waitFor();assert.doesNotMatch(await out.innerText(),/applied/);
 assert.deepEqual(calls.at(-2),{action:'reconcile',scope:'master',id:'',confirm:true});
 await target('node:a');await mode('inherit');status.common=[];awg.applied=awg.override=['1.1.1.1'];await click('#exit-dns-load');await el('#exit-dns-mode:enabled').waitFor();await mode('inherit');
 result=r=>{awg.applied=[];return r.fulfill({json:{scope:'awg',id:'a',state:'applied',token}})};
 await check();await question.waitFor();assert.doesNotMatch(await question.innerText(),/8\.8\.8\.8/);await confirm();
 await out.getByText(/unconfirmed/).waitFor(); // Same DNS list is not proof of removing an override.
 awg.override=[];await click('#exit-dns-load');await el('#exit-dns-mode:enabled').waitFor();
 await check();await confirm();await out.getByText(/DNS applied/).waitFor();
 await target('master');await mode('custom');await servers.fill('2606:4700:4700::1111');
 result=r=>r.fulfill({json:{scope:'master',id:'',state:'reverted',token:'wrong'}});await check();await confirm();await el('#exit-dns-result:enabled').waitFor();
 assert.match(await out.innerText(),/unconfirmed/);assert.doesNotMatch(await out.innerText(),/restored/);
 result=r=>r.fulfill({json:{scope:'master',id:'',state:'reverted',token}});await click('#exit-dns-result');await out.getByText(/restored/).waitFor();
 assert.equal(await servers.inputValue(),'2606:4700:4700::1111');
 const drift={state:'preview',token,scope:'master',id:'',restart:true,drift:true,previous:['9.9.9.9'],proposed:['2606:4700:4700::1111']};
 await mode('default');reply=r=>r.fulfill({json:{...drift,proposed:defaults}});
 await check();await question.waitFor();assert.match(await question.innerText(),/differ.*9\.9\.9\.9.*restore.*1\.1\.1\.1.*8\.8\.8\.8.*restart/is);
 await click('dialog.decision .cancel');await question.waitFor({state:'detached'});assert.equal(calls.at(-1).action,'preview');await mode('custom');
 for(const bad of [{drift:'true'},{drift:false},{previous:[]},{previous:defaults},{previous:['PRIVATE']},{previous:['1.0.0.1','1.0.0.1']},{proposed:defaults},{restart:false}]){
  reply=r=>r.fulfill({json:{...drift,...bad}});await check();await out.getByText(/Refresh/).waitFor();assert.equal(await question.count(),0);
 }
 reply=r=>r.fulfill({json:drift});await check();await question.waitFor();assert.match(await question.innerText(),/differ.*9\.9\.9\.9.*2606:4700:4700::1111.*restart/s);
 await click('dialog.decision .cancel');await question.waitFor({state:'detached'});assert.equal(calls.at(-1).action,'preview');
 await p.evaluate(()=>{locale='ru';applyLang()});await check();await question.waitFor();assert.match(await question.innerText(),/расхождение.*9\.9\.9\.9.*2606:4700:4700::1111.*перезапустится/is);
 result=r=>{status.master=drift.proposed;return r.fulfill({json:{scope:'master',id:'',state:'applied'}})};
 await confirm();await el('#exit-dns-result:enabled').waitFor();assert.match(await out.innerText(),/не подтверждён/);
 assert.deepEqual(calls.at(-2),{action:'apply',token,confirm:true,accept_drift:true});
 result=r=>r.fulfill({json:{scope:'master',id:'',state:'applied',token}});await click('#exit-dns-result');await out.getByText(/DNS применены/).waitFor();
 await p.evaluate(()=>{locale='en';applyLang()});
 await p.evaluate(()=>{expertMode=true;applyExpert();return openNodeHub('n/?')});
 await click('[data-node-section=connection] > summary');await el('#node-page').evaluate(e=>window.originalNode=e);
 const cache=el('[data-address-check]');await cache.getByText('Show addresses').click();await cache.getByText(/verified .*expires/).waitFor();
 await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await cache.innerText(),/Показать адреса.*2001:db8::1.*проверен.*срок до/s);
 await p.evaluate(()=>{locale='en';applyLang()});assert.doesNotMatch(await cache.innerText(),/[а-яё]/i);
 await click('#node-exit-dns');await el('#modal #exit-dns-target:enabled').waitFor();
 assert.equal(await el('#exit-dns-target').inputValue(),'node:'+node.id);
 for(const width of [1366,390,320]){await p.setViewportSize({width,height:820});await fits()}
 let release,started;const waiting=new Promise(resolve=>started=resolve);
 reply=async r=>{started();await new Promise(resolve=>release=resolve);return r.fulfill({json:{state:'preview',scope:'node',id:node.id,token,previous:defaults,proposed:defaults,restart:true}})};
 await check();await waiting;await p.keyboard.press('Escape');await el('#node-page').waitFor();release();
 assert(await el('#node-page').evaluate(e=>e===window.originalNode));
 await el('[data-group=server-dns] #exit-dns-load:enabled').waitFor({state:'attached'});
 assert.equal(await question.count(),0);assert.equal(calls.at(-1).action,'preview');
 assert(!urls.concat(logs).some(v=>v.includes(token)));assert.deepEqual(errors,[]);
 } finally {await browser.close()}
 })().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = &buf
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("exit DNS UI: %v %s", err, out)
	}
}

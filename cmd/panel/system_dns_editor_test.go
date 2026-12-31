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

func TestSystemDNSEditorBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("requires XKIT_UI_CHROMIUM")
	}
	var html bytes.Buffer
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	if err := tmpl.Execute(&html, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
const {chromium}=require('playwright'),assert=require('node:assert/strict');
const html=require('fs').readFileSync(0,'utf8');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 const p=await browser.newPage({viewport:{width:320,height:820},serviceWorkers:'block'});
 p.setDefaultTimeout(4000);
 const errors=[],calls=[],logs=[];
 p.on('pageerror',e=>errors.push(e.message));p.on('console',m=>logs.push(m.text()));
 const fixture=k=>({nodes:[],dashboard:{nodes:[]},'settings?key=expert_mode':{value:''},'setup-status':{complete:true}}[k]||{});
 const preview='1799999999'+'a'.repeat(64),vote='b'.repeat(64),ip6='2001:db8:ffff:ffff:ffff:ffff:ffff:ffff';
 const before=['192.0.2.1','192.0.2.2'],after=['198.51.100.2','203.0.113.3',ip6];
 const base={owner:'file',writable:true,current:before,previous:false,original:false,state:'idle'};
 const measured={probe_seconds:5,system:{status:'ok',ms:32},reserve:{status:'ok',ms:1032,server:before[1]}};
 let state={...base,owner:'systemd-resolved',writable:false,current:['127.0.0.53'],reason:'unsupported'};
 const checks=ips=>ips.flatMap(server=>['udp','tcp'].flatMap(network=>['A','AAAA'].map(type=>({server,network,type,ms:47,status:type==='A'?'ok':'empty',answers:type==='A'?['192.0.2.222']:[]}))));
 let invalidBackup=false,changePreview,restoreOrder,lose='',plan,refuse=false,malformed=false,denyApply=false;
 let refuseConfirm='',busyStatus=false;
 await p.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url()),k=u.pathname.replace('/lab/api/','');
  if(u.href.includes(preview)||u.href.includes(vote))errors.push('token in URL');
  if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
  if(['/lab/guide/view.js','/lab/guide/ru.md','/lab/guide/en.md'].includes(u.pathname))return route.fulfill({path:'web'+u.pathname.slice(4),contentType:u.pathname.endsWith('.js')?'text/javascript':'text/plain;charset=utf-8'});
  if(k==='panel-snapshot')return route.fulfill({json:{results:u.searchParams.getAll('read').map(x=>({status:200,body:fixture(x)}))}});
  if(k!=='server/dns/system')return route.fulfill({json:fixture(k+u.search)});
  if(u.search||req.method()!=='POST'||req.headers()['content-type']!=='application/json')errors.push('unexpected request');
  const body=req.postDataJSON(),action=body.action;calls.push(body);
  let response=state;
  if(action==='check')response={...state,...measured,reserve:{...measured.reserve,server:state.current[1]},checks:[{server:state.current[0],network:'udp',type:'A',ms:25,status:'ok',answers:['192.0.2.123']}]};
  if(action==='check'&&state.current.length>16)response.checks=checks(state.current.slice(0,16));
  if(action==='preview'){
   plan=body.restore?(restoreOrder||before):body.servers;
   const results=checks(plan);
   if(malformed)results[0].server=before[0];
   if(refuse){
    results[0]={...results[0],status:'timeout',ms:2001,answers:[]};
    for(const [i,status] of ['NXDOMAIN','SERVFAIL','REFUSED'].entries())results[i+4]={...results[i+4],status,answers:[]};
    return route.fulfill({status:409,json:{state:'error',reason:'probe_failed',raw:'PRIVATE',proposed:plan,checks:results}})
   }
   response={...state,...(body.reorder?{reorder:true}:{}),state:'preview',token:preview,proposed:plan,checks:results,probe_seconds:5,timeout_seconds:body.restore?5:1,reason:body.restore?'reserve_over_budget':''};
   changePreview?.(response);
  }
  if(action==='apply'){
   if(denyApply){
    lose='status';const results=checks(plan);results[2]={...results[2],ms:1759,status:'timeout',answers:[]};
    return route.fulfill({status:409,json:{state:'error',reason:'probe_failed',proposed:plan,checks:results}});
   }
   state={...base,...(body.reorder||restoreOrder?{reorder:true,reorder_only:true,resolver_limit:3}:{}),state:'pending',writable:false,current:plan,proposed:plan,updated_at:1700000000,remaining_seconds:70,timeout_seconds:body.restore?5:1};
   response={...state,...measured,...(changePreview&&!restoreOrder?{nodes_checked:7,degraded:true,reason:'reserve_over_budget'}:{}),token:vote,reserve:{...measured.reserve,server:invalidBackup?plan[3]:plan[1]}};
  }
  if(action==='confirm'&&refuseConfirm){
   const mode=refuseConfirm;refuseConfirm='';
   if(mode==='lost')return route.abort();
   if(mode==='changed')state={...state,updated_at:state.updated_at+1};
   busyStatus=mode==='busy-status';
   const headers=mode==='worker'?{}:{'X-XKIT-DNS-Confirm':'not-started'};
   return route.fulfill({status:409,headers,json:{state:'error',reason:'busy'}});
  }
  if(action==='status'&&busyStatus){busyStatus=false;return route.fulfill({status:409,json:{state:'error',reason:'busy'}})}
  if(action==='confirm')response=state={...base,...(state.reorder?{reorder:true,reorder_only:true,resolver_limit:3}:{}),current:plan,state:'confirmed',previous:true,original:true};
  if(action==='rollback')response=state={...base,current:after,state:'rolled_back',previous:true,original:true};
  if(lose===action){lose='';return route.abort();}
  return route.fulfill({json:response});
 });
 const group=p.locator('[data-group=server-dns]'),editor=group.locator('#sysdns'),inputs=editor.locator('input');
 const btn=id=>editor.locator('#sysdns-'+id),click=id=>btn(id).click();
 const open=async()=>{
  await p.evaluate(()=>show('settings'));await group.locator('summary').first().click();
  assert.equal(await editor.count(),1,'system editor missing');await editor.locator('summary').first().click();
 };
 const text=async re=>editor.getByText(re).first().waitFor();
 const fits=async()=>assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
 const privateVote=async()=>{
  const data=await p.evaluate(()=>document.body.innerHTML+JSON.stringify(localStorage)+JSON.stringify(sessionStorage));
  for(const key of [preview,vote])assert.ok(!data.includes(key)&&!logs.join('').includes(key));
 };
 await p.goto('https://panel.invalid/lab/');assert.equal(calls.length,0);await open();
 // The client must not cancel a slow preflight plus the independent trial window.
 await p.evaluate(()=>{
  const send=window.fetchWithTimeout;window.dnsBudgets={};
  window.fetchWithTimeout=(url,options,ms)=>{
   if(url.endsWith('/server/dns/system'))window.dnsBudgets[JSON.parse(options.body).action]=ms;
   return send(url,options,ms);
  };
 });
 await text(/systemd-resolved/);assert.match(await editor.innerText(),/только чтение/i);
 assert.equal(await btn('preview').isVisible(),false);assert.deepEqual(calls,[{action:'status'}]);
 state=base;await click('status');await inputs.first().waitFor();assert.equal(await inputs.first().inputValue(),before[0]);
 await inputs.first().fill(after[1]);await inputs.nth(1).fill(after[0]);await editor.getByRole('button',{name:/выше/i}).first().click();
 await click('add');await inputs.nth(2).fill(ip6);await click('check');await text(/1032/);
 assert.deepEqual(calls.at(-1),{action:'check'});assert.match(await editor.innerText(),/5 с/);
 assert.deepEqual(await inputs.evaluateAll(xs=>xs.map(x=>x.value)),after);await fits();
 await p.evaluate(()=>{locale='en';document.documentElement.dataset.theme='light';applyLang()});
 assert.doesNotMatch(await editor.innerText(),/[а-яё]/i);await fits();
 const dialog=p.locator('dialog.decision'),yes=()=>dialog.locator('.accept').click();
 await click('preview');await dialog.waitFor();const msg=await dialog.innerText();
 for(const val of [...before,...after,'90','1 s','SSH','UDP','TCP','AAAA','no records','47 ms','192.0.2.222'])assert.ok(msg.includes(val),val);
 assert.doesNotMatch(msg,/1032|192\.0\.2\.123/);
 await privateVote();await dialog.locator('.cancel').click();await dialog.waitFor({state:'hidden'});
 assert.deepEqual(calls.at(-1),{action:'preview',servers:after});
 refuse=true;await click('preview');await text(/failed|unavailable|refused/i);refuse=false;
 assert.doesNotMatch(await editor.innerText(),/PRIVATE|1032|192\.0\.2\.123/);assert.equal(await inputs.last().inputValue(),ip6);
 const probes=btn('probes');assert.match(await probes.innerText(),/proposed.*198\.51\.100\.2.*UDP.*timed out.*2001 ms.*TCP.*192\.0\.2\.222/is);
 assert.match(await probes.innerText(),/UDP.*NXDOMAIN.*SERVFAIL.*TCP.*REFUSED/s);assert(!await dialog.isVisible());
 await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await probes.innerText(),/предложенн.*нет ответа вовремя.*нет записей/is);await fits();
 await p.evaluate(()=>{locale='en';applyLang()});await inputs.last().fill(ip6);assert(!await probes.isVisible());
 malformed=true;await click('preview');await text(/unavailable/i);assert(!await dialog.isVisible());assert(!await probes.isVisible());malformed=false;
 await click('preview');await yes();await btn('confirm').waitFor();await privateVote();await fits();
 assert.ok(await btn('time').evaluate(el=>el===document.activeElement&&el.getBoundingClientRect().top>=0&&el.getBoundingClientRect().bottom<=innerHeight),'return focus to the trial countdown, not the confirm button');
 assert.deepEqual(calls.at(-1),{action:'apply',servers:after,token:preview,confirm:true});
 assert.match(await editor.innerText(),/auto.*rollback/i);await click('confirm');await text(/confirmed/i);
 assert.deepEqual(calls.at(-1),{action:'confirm',token:vote,confirm:true});
 const budgets=await p.evaluate(()=>window.dnsBudgets);
 assert.ok(budgets.apply>=180000&&budgets.confirm>=120000,JSON.stringify(budgets));
 await click('previous');await dialog.waitFor();assert.match(await dialog.innerText(),/5 s/);
 assert.deepEqual(calls.at(-1),{action:'preview',restore:'previous'});await yes();await btn('rollback').waitFor();
 assert.deepEqual(calls.at(-1),{action:'apply',restore:'previous',token:preview,confirm:true});
 lose='rollback';await click('rollback');await text(/rolled back/i);
 assert.deepEqual(calls.slice(-2),[{action:'rollback',token:vote,confirm:true},{action:'status'}]);
 lose='apply';await click('original');await yes();await text(/auto.*rollback/i);
 assert.deepEqual(calls.slice(-2),[{action:'apply',restore:'original',token:preview,confirm:true},{action:'status'}]);
 assert.equal(await btn('confirm').isVisible(),false);assert.equal(await btn('rollback').isVisible(),false);
 state={...state,remaining_seconds:1};await p.reload();await open();await text(/автооткат/i);
 assert.equal(await btn('confirm').isVisible(),false);await privateVote();
 // The worker rounds remaining_seconds down, so a status read at zero can still see pending.
 state={...state,remaining_seconds:0};setTimeout(()=>{state={...base,state:'rolled_back',current:after}},1450);
 await text(/восстановлены/i);
 assert.equal(calls.filter(c=>c.action==='apply').length,3);assert.equal(calls.at(-1).action,'status');
 const count=calls.length;await inputs.nth(1).fill(after[0]);await click('preview');assert.match(await btn('message').innerText(),/разных публичных IP/);
 assert.equal(calls.length,count);assert.equal(await dialog.isVisible(),false);
 denyApply=true;await inputs.nth(1).fill('203.0.113.11');await click('preview');await yes();await text(/Результат неизвестен/);
 assert.deepEqual(calls.slice(count).map(b=>b.action),['preview','apply','status']);assert.match(await probes.innerText(),/TCP.*1759 мс/s);
 state={...base,writable:false,state:'conflict',reason:'external_change'};await click('status');await text(/изменён извне/);
 assert.equal(await btn('preview').isVisible(),false);
 const current=[ip6,'203.0.113.20','192.0.2.9','198.51.100.28'];
 const ordered=[current[1],current[2],ip6,current[3]];
 state={...base,current,reorder_only:true,resolver_limit:3,interface_manager:'networkd'};
 await click('status');
 await p.waitForFunction(()=>!document.querySelector('#sysdns-status').disabled);
 const values=()=>inputs.evaluateAll(xs=>xs.map(x=>x.value));
 assert.deepEqual(await values(),current,'the complete list must be editable in order-only mode');
 assert.equal(await editor.locator('input:not([readonly])').count(),0);
 assert.equal(await btn('add').isVisible(),false);await fits();
 await inputs.first().press('Alt+ArrowDown');
 await editor.getByRole('button',{name:/ниже/i}).nth(1).click();
 assert.deepEqual(await values(),ordered);
 await p.evaluate(()=>{locale='en';expertMode=true;applyExpert();applyLang()});
 assert.deepEqual(await values(),ordered);await fits();assert.doesNotMatch(await editor.innerText(),/[а-яё]/i);
 for(const lang of ['ru','en']){
  await p.evaluate(l=>{locale=l;applyLang()},lang);
  await editor.locator('[data-guide=server-dns]').press('Enter');
  const article=p.locator('#guide-body article[data-topic=server-dns]');await article.waitFor();
  const body=await article.innerText();
  for(const s of ['2–16','Alt','options timeout:1 attempts:2','90','120',lang==='ru'?'после перезагрузки':'after a reboot'])assert.ok(body.toLowerCase().includes(s.toLowerCase()),lang+': '+s);
  await p.locator('#guide-close').click();await article.waitFor({state:'detached'});
  assert.deepEqual(await values(),ordered);await fits();
 }
 denyApply=false;
 await click('preview');await dialog.waitFor();
 assert.deepEqual(calls.at(-1),{action:'preview',servers:ordered,reorder:true});
 assert.match(await dialog.innerText(),/order only/i);await yes();await btn('confirm').waitFor();
 assert.deepEqual(calls.at(-1),{action:'apply',servers:ordered,reorder:true,token:preview,confirm:true});
 await click('confirm');await text(/confirmed/i);await privateVote();
 assert.deepEqual(calls.at(-1),{action:'confirm',token:vote,confirm:true});
 const refresh=async next=>{
  state=next;await click('status');await p.waitForFunction(()=>!document.querySelector('#sysdns-status').disabled);
 };
 const many=Array.from({length:17},(_,i)=>'203.0.113.'+(i+5));
 await refresh({...base,current:many,reason:'too_many_servers',writable:false,resolver_limit:3});
 assert.ok((await editor.innerText()).includes(many.join(' → ')));assert.match(await editor.innerText(),/first 3.*limited.*16/is);
 assert.equal(await btn('preview').isVisible(),false);await fits();
 await refresh({...base,state:'confirmed',changed:true,reason:'external_change',previous:true});
 assert.doesNotMatch(await editor.innerText(),/settings confirmed/i);assert.match(await editor.innerText(),/changed outside/i);
 assert.equal(await btn('previous').isVisible(),false);
 await refresh({...base,partial:true});assert.match(await editor.innerText(),/incomplete/i);assert.equal(await btn('preview').isVisible(),false);
 await refresh({...base,current,interface_manager:'netplan',resolver_limit:3});
 assert.match(await editor.innerText(),/Netplan.*interface/is);
 await click('check');await text(/1032/);
 await inputs.first().press('Alt+ArrowDown');
 assert.doesNotMatch(await editor.innerText(),/1032/);
 await click('preview');await dialog.waitFor();assert.equal(calls.at(-1).reorder,true);await dialog.locator('.cancel').click();
 await inputs.first().fill('198.51.100.87');await click('preview');await dialog.waitFor();
 assert.equal('reorder' in calls.at(-1),false);assert.match(await dialog.innerText(),/options timeout:1 attempts:2/);
 await dialog.locator('.cancel').click();
 const n=calls.length;
 for(const ip of ['','10.2.3.4','::1','::ffff:c000:201','192.0.2.1:53','fe80::a','127.0.0.1','2001:DB8:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF']){
  await inputs.first().fill(ip);await click('preview');assert.match(await btn('message').innerText(),/distinct public IPs/);
 }
 assert.equal(calls.length,n);
 await refresh({...base,current:many.slice(0,16),resolver_limit:3});
 assert.equal(await inputs.count(),16);assert.equal(await btn('add').isVisible(),false);await fits();
 await editor.getByRole('button',{name:/remove/i}).last().click();assert.equal(await inputs.count(),15);
 await click('add');await inputs.last().fill(ip6);await click('preview');await dialog.waitFor();
 assert.deepEqual(calls.at(-1),{action:'preview',servers:[...many.slice(0,15),ip6]});
 await dialog.locator('.cancel').click();await fits();
 // Failed servers may only remain as a degraded tail on a verified reorder.
 await refresh({...base,current,resolver_limit:3,reorder_only:true});
 const prior=calls.length;
 await click('preview');assert.equal(calls.length,prior);assert.match(await btn('message').innerText(),/unchanged/i);
 await inputs.first().press('Alt+ArrowDown');
 const sequence=await values();
 const fail=(r,i=12,status='timeout')=>Object.assign(r.checks[i],{status,answers:[]});
 const reject=async edit=>{
  changePreview=edit;await click('preview');await btn('message').getByText(/unavailable/i).waitFor();
  assert.equal(await dialog.isVisible(),false);assert.equal(calls.at(-1).action,'preview');
 };
 await reject(r=>delete r.reorder);
 await reject(r=>r.reorder='true');
 await reject(r=>r.current=r.current.slice().reverse());
 await reject(r=>r.partial=true);
 await reject(r=>r.changed=true);
 await reject(r=>r.checks[0].answers=['127.0.0.1']);
 await reject(r=>r.checks[0].answers=['2001:db8::1']);
 await reject(r=>r.checks.pop());
 await reject(r=>r.checks[0]=r.checks[1]);
 await reject(r=>fail(r));
 await inputs.nth(2).press('Alt+ArrowUp');
 await reject(r=>{r.degraded=true;fail(r,4)});
 await inputs.nth(1).press('Alt+ArrowDown');
 await reject(r=>{r.degraded=true;fail(r,4)}); // the second must work even when its relative position is unchanged
 await reject(r=>{r.degraded=true;fail(r,0)});
 await reject(r=>{r.degraded=true;fail(r,4);fail(r,8)});
 await reject(r=>{r.degraded=true;fail(r,12,'incomplete')});
 await reject(r=>{r.degraded=true;fail(r,12,'PRIVATE')});
 await reject(r=>{r.degraded=true;fail(r,12,'cancelled')});
 changePreview=r=>{r.timeout_seconds=5;r.degraded=true;r.reason='reserve_over_budget';fail(r)};
 await click('preview');await dialog.waitFor();const warning=await dialog.innerText();
 assert.match(warning,/order only.*failed checks.*failover.*90/is);assert.doesNotMatch(warning,/attempts:2|PRIVATE/);
 assert.ok(await dialog.evaluate(el=>el.scrollWidth===el.clientWidth));
 await yes();await btn('confirm').waitFor();assert.deepEqual(calls.at(-1),{action:'apply',servers:sequence,reorder:true,token:preview,confirm:true});
 assert.match(await editor.innerText(),/failed checks/i);assert.match(await editor.innerText(),/nodes checked by name: 7/i);
 await click('confirm');await text(/confirmed/i);
 restoreOrder=current;changePreview=r=>{r.reorder=true};
 await click('previous');await dialog.waitFor();assert.match(await dialog.innerText(),/order only/i);
 assert.deepEqual(calls.at(-1),{action:'preview',restore:'previous'});
 await yes();await btn('confirm').waitFor();assert.deepEqual(calls.at(-1),{action:'apply',restore:'previous',token:preview,confirm:true});
 await click('confirm');await text(/confirmed/i);assert.deepEqual(await values(),current);
 await privateVote();await fits();
 await refresh({...base,current,reason:'managed',writable:false,owner:'networkmanager'});
 assert.match(await editor.innerText(),/NetworkManager.*another service/is);
 await refresh({...base,current,reason:'ownership_uncertain',writable:false});assert.match(await editor.innerText(),/uncertain/i);
 await refresh({...base,current,reason:'unknown',writable:false,system:{status:'PRIVATE',ms:2}});
 assert.doesNotMatch(await editor.innerText(),/PRIVATE|uncertain/i);
 await refresh({...base,current,resolver_limit:3});
 await inputs.first().press('Alt+ArrowDown');changePreview=undefined;restoreOrder=undefined;
 const beforeExpiry=calls.length;
 await click('preview');await dialog.waitFor();
 await p.evaluate(()=>{const t=Date.now();Date.now=()=>t+121000});await yes();await text(/expired/i);
 assert.equal(calls.length,beforeExpiry+1);assert.equal(calls.at(-1).action,'preview');
 // A fourth server cannot be proof of effective failover. Never issue a vote on such a response.
 invalidBackup=true;await click('preview');await yes();
 await p.waitForFunction(()=>!document.querySelector('#sysdns-status').disabled);
 assert.deepEqual(calls.slice(-2).map(c=>c.action),['apply','status']);assert.equal(await btn('confirm').isVisible(),false);
 await refresh({...base,current,state:'confirmed',reason:'external_change'});
 assert.equal(await btn('preview').isVisible(),false);assert.doesNotMatch(await editor.innerText(),/settings confirmed/i);
 await refresh({...base,current:many,reason:'too_many_servers',writable:false,resolver_limit:3});
 await click('check');await text(/1032/);assert.ok((await editor.innerText()).includes(many.join(' → ')));
 if(!await probes.evaluate(el=>el.open))await probes.locator('summary').click();
 assert.match(await probes.innerText(),/203\.0\.113\.20 · IPv4/);assert.doesNotMatch(await probes.innerText(),/203\.0\.113\.21 · IPv4/);
 await fits();
 invalidBackup=false;
 for(const mode of ['early','busy-status','worker','lost','changed']){
  await refresh(base);await inputs.first().fill(after[0]);
  await click('preview');await yes();await btn('confirm').waitFor();
  const start=calls.length;refuseConfirm=mode;
  await click('confirm');await p.waitForFunction(()=>!document.querySelector('#sysdns-status').disabled);
  assert.deepEqual(calls.slice(start),[{action:'confirm',token:vote,confirm:true},{action:'status'}],mode);
  const controls=async visible=>{
   for(const action of ['confirm','rollback'])assert.equal(await btn(action).isVisible(),visible,mode+': '+action);
   await privateVote();
  };
  if(mode==='busy-status'){
   await controls(false);await p.evaluate(()=>systemDNS.run('rollback'));assert.equal(calls.length,start+2);
   await refresh(state);
  }
  if(mode==='early'||mode==='busy-status'){
   await controls(true);
   const action=mode==='early'?'confirm':'rollback';
   await click(action);await text(action==='confirm'?/settings confirmed/i:/rolled back/i);
   assert.deepEqual(calls.at(-1),{action,token:vote,confirm:true});
   assert.deepEqual(calls.slice(start).map(c=>c.action),mode==='early'?['confirm','status','confirm']:['confirm','status','status','rollback']);
  }else{
   await controls(false);await refresh({...state,updated_at:1700000000});await controls(false);
  }
 }
 assert.deepEqual(errors,[]);
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = &html
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("system DNS editor: %v %s", err, out)
	}
}

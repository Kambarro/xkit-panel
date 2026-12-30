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
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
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
 const before=['192.0.2.1','192.0.2.2'],after=['1.0.0.1','1.1.1.1',ip6];
 const base={owner:'file',writable:true,current:before,previous:false,original:false,state:'idle'};
 const measured={probe_seconds:5,system:{status:'ok',ms:32},reserve:{status:'ok',ms:1032,server:before[1]}};
 let state={...base,owner:'systemd-resolved',writable:false,current:['127.0.0.53'],reason:'unsupported'};
 const checks=ips=>ips.flatMap(server=>['udp','tcp'].flatMap(network=>['A','AAAA'].map(type=>({server,network,type,ms:47,status:type==='A'?'ok':'empty',answers:type==='A'?['192.0.2.222']:[]}))));
 let lose='',plan,refuse=false,malformed=false,denyApply=false;
 await p.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url()),k=u.pathname.replace('/lab/api/','');
  if(u.href.includes(preview)||u.href.includes(vote))errors.push('token in URL');
  if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
  if(k==='panel-snapshot')return route.fulfill({json:{results:u.searchParams.getAll('read').map(x=>({status:200,body:fixture(x)}))}});
  if(k!=='server/dns/system')return route.fulfill({json:fixture(k+u.search)});
  if(u.search||req.method()!=='POST'||req.headers()['content-type']!=='application/json')errors.push('unexpected request');
  const body=req.postDataJSON(),action=body.action;calls.push(body);
  let response=state;
  if(action==='check')response={...state,...measured,checks:[{server:before[0],network:'udp',type:'A',ms:25,status:'ok',answers:['192.0.2.123']}]};
  if(action==='preview'){
   plan=body.restore?before:body.servers;
   const results=checks(plan);
   if(malformed)results[0].server=before[0];
   if(refuse){
    results[0]={...results[0],status:'timeout',ms:2001,answers:[]};
    for(const [i,status] of ['NXDOMAIN','SERVFAIL','REFUSED'].entries())results[i+4]={...results[i+4],status,answers:[]};
    return route.fulfill({status:409,json:{state:'error',reason:'probe_failed',raw:'PRIVATE',proposed:plan,checks:results}})
   }
   response={...state,state:'preview',token:preview,proposed:plan,checks:results,probe_seconds:5,timeout_seconds:body.restore?5:1,reason:body.restore?'reserve_over_budget':''};
  }
  if(action==='apply'){
   if(denyApply){
    lose='status';const results=checks(plan);results[2]={...results[2],ms:1759,status:'timeout',answers:[]};
    return route.fulfill({status:409,json:{state:'error',reason:'probe_failed',proposed:plan,checks:results}});
   }
   state={...base,state:'pending',writable:false,current:plan,proposed:plan,updated_at:1700000000,remaining_seconds:70,timeout_seconds:body.restore?5:1};
   response={...state,...measured,token:vote,reserve:{...measured.reserve,server:plan[1]}};
  }
  if(action==='confirm')response=state={...base,current:plan,state:'confirmed',previous:true,original:true};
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
 await text(/systemd-resolved/);assert.match(await editor.innerText(),/только чтение/i);
 assert.equal(await btn('preview').isVisible(),false);assert.deepEqual(calls,[{action:'status'}]);
 state=base;await click('status');await inputs.first().waitFor();assert.equal(await inputs.first().inputValue(),before[0]);
 await editor.getByText('Cloudflare',{exact:true}).click();await editor.getByRole('button',{name:/выше/i}).first().click();
 await inputs.nth(2).fill(ip6);await click('check');await text(/1032/);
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
 const probes=btn('probes');assert.match(await probes.innerText(),/proposed.*1\.0\.0\.1.*UDP.*timed out.*2001 ms.*TCP.*192\.0\.2\.222/is);
 assert.match(await probes.innerText(),/UDP.*NXDOMAIN.*SERVFAIL.*TCP.*REFUSED/s);assert(!await dialog.isVisible());
 await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await probes.innerText(),/предложенн.*нет ответа вовремя.*нет записей/is);await fits();
 await p.evaluate(()=>{locale='en';applyLang()});await inputs.last().fill(ip6);assert(!await probes.isVisible());
 malformed=true;await click('preview');await text(/unavailable/i);assert(!await dialog.isVisible());assert(!await probes.isVisible());malformed=false;
 await click('preview');await yes();await btn('confirm').waitFor();await privateVote();await fits();
 assert.deepEqual(calls.at(-1),{action:'apply',servers:after,token:preview,confirm:true});
 assert.match(await editor.innerText(),/auto.*rollback/i);await click('confirm');await text(/confirmed/i);
 assert.deepEqual(calls.at(-1),{action:'confirm',token:vote,confirm:true});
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
 denyApply=true;await inputs.nth(1).fill('8.8.8.8');await click('preview');await yes();await text(/Результат неизвестен/);
 assert.deepEqual(calls.slice(count).map(b=>b.action),['preview','apply','status']);assert.match(await probes.innerText(),/TCP.*1759 мс/s);
 state={...base,writable:false,state:'conflict',reason:'external_change'};await click('status');await text(/изменён извне/);
 assert.equal(await btn('preview').isVisible(),false);
 assert.deepEqual(errors,[]);
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = &html
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("system DNS editor: %v %s", err, out)
	}
}

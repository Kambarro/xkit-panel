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

func TestServerDNSBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("requires XKIT_UI_CHROMIUM")
	}
	var buf bytes.Buffer
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	if err := tmpl.Execute(&buf, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
 const {chromium}=require('playwright'),assert=require('node:assert/strict');
 const html=require('fs').readFileSync(0,'utf8');
 (async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 const p=await browser.newPage({viewport:{width:320,height:820},serviceWorkers:'block'});
 p.setDefaultTimeout(4500);
 const errors=[],posts=[],diagnostics=[];p.on('pageerror',e=>errors.push(e.message));
 const fixture=k=>({nodes:[],dashboard:{nodes:[]},'settings?key=expert_mode':{value:''},'setup-status':{complete:true}}[k]||{});
 const server='2001:db8:ffff:ffff:ffff:ffff:ffff:ffff';
 const configured=[server,...Array.from({length:16},(_,i)=>'192.0.2.'+(i+11))];
 const result={configured,limited:true,resolver_limit:3,checked_at:1700000000,name:'example.com.',probe_seconds:5,xray_disk:['resolver.example'],system:{status:'ok',ms:5800,answers:['192.0.2.1']},checks:['udp','tcp'].flatMap(network=>['A','AAAA'].map(type=>({network,type,server,ms:network==='udp'?2000:17,status:network==='udp'?'timeout':'ok',answers:network==='udp'?[]:[type==='A'?'192.0.2.1':server]})))};
 result.checks=configured.slice(0,16).flatMap(ip=>result.checks.map(c=>({...c,server:ip})));
 result.system.server=configured[1];
 await p.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url()),k=u.pathname.replace('/lab/api/','');
  if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
  if(k==='panel-snapshot')return route.fulfill({json:{results:u.searchParams.getAll('read').map(x=>({status:200,body:fixture(x)}))}});
  if(k==='server/dns/resolvers'){
   diagnostics.push(JSON.parse(req.postData()));
   return route.fulfill({json:{name:result.name,checked_at:result.checked_at,omitted:1,checks:[{server:'dns.google',type:'A',network:'doh',status:'tls_failed',ms:30}]}});
  }
  if(k==='server/dns/targets'){
   diagnostics.push(JSON.parse(req.postData()));
   if(diagnostics.length===4)return route.fulfill({json:{nodes:[]}});
   if(diagnostics.length===5)return route.fulfill({status:503,json:{reason:'unavailable'}});
   return route.fulfill({json:{nodes:[{name:'Disabled',enabled:false,id:'one',awg:false},{name:'<b>Active</b>',enabled:true,id:'two',awg:true}]}});
  }
  if(k==='server/dns/node'){
   diagnostics.push(JSON.parse(req.postData()));
   return route.fulfill({json:{state:'unavailable'}});
  }
  if(k==='server/dns/check'){
   posts.push([req.method(),req.postData(),u.search]);
   if(posts.length===2)return route.fulfill({status:200,contentType:'text/html',body:'<p>PRIVATE</p>'});
   return route.fulfill({json:result});
  }
  return route.fulfill({json:fixture(k+u.search)});
 });
 await p.goto('https://panel.invalid/lab/');await p.evaluate(()=>show('settings'));
 const group=p.locator('[data-group=server-dns]');
 await group.locator('summary').first().click();assert.equal(posts.length,0);
 const button=p.locator('#server-dns-check'),out=p.locator('#server-dns-result');
 await button.click();await out.getByText(/resolver.example/).first().waitFor();
 assert.ok((await out.innerText()).includes(configured.join(' → ')),'do not infer the file contents from direct checks');
 assert.match(await out.innerText(),/первые 3/i);assert.match(await out.innerText(),/16/);
 assert.match(await out.innerText(),/5800/);assert.match(await out.innerText(),/UDP/);assert.match(await out.innerText(),/TCP/);
 assert.match(await out.innerText(),/дольше/);assert.match(await out.innerText(),/не ответил/);
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
 await p.evaluate(()=>{locale='en';document.documentElement.dataset.theme='light';applyLang()});
 assert.match(await out.innerText(),/responded.*192\.0\.2\.11/i);
 assert.match(await out.innerText(),/192\.0\.2\.25 · IPv4/);assert.doesNotMatch(await out.innerText(),/192\.0\.2\.26 · IPv4/);
 assert.match(await out.innerText(),/first 3/i);assert.match(await out.innerText(),/limited/i);
 assert.match(await out.innerText(),/longer/);assert.doesNotMatch(await out.innerText(),/[а-яё]/i);
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
 await p.evaluate(()=>{
  const out=document.getElementById('server-dns-result');
  out.report.resolver_limit=0;
  for(const r of out.report.checks)if(r.network==='udp'){r.status='incomplete';r.ms=0;}
  showServerDNS();
 });
 assert.match(await out.innerText(),/limit unknown/i);assert.doesNotMatch(await out.innerText(),/first 3/i);
 assert.doesNotMatch(await out.innerText(),/incomplete\s*·\s*0 ms.*2 s|timed out over UDP|after 2 s/i);
 await p.evaluate(()=>{locale='ru';applyLang()});
 assert.doesNotMatch(await out.innerText(),/incomplete|не ответил по UDP|за 2 с/);
 await p.evaluate(()=>{locale='en';applyLang()});
 await button.click();await out.getByText(/could not/i).first().waitFor();
 assert.doesNotMatch(await out.innerText(),/PRIVATE|5800/);
 assert.equal(diagnostics.length,0);
 await p.locator('#dns-xray-test').click();
 const extra=p.locator('#dns-xray-result');await extra.getByText(/dns.google/).first().waitFor();
 assert.match(await extra.innerText(),/TLS/);assert.match(await extra.innerText(),/DoH/);
 await p.locator('#dns-targets-load').click();
 const nodes=p.locator('#dns-targets');await nodes.getByText('Disabled',{exact:true}).waitFor();
 assert.equal(await nodes.locator('b').count(),0);assert.equal(await nodes.getByText('Check inside AWG',{exact:true}).count(),1);
 await nodes.getByText('Check inside AWG',{exact:true}).click();
 await nodes.getByText(/not confirmed/i).first().waitFor();
 assert.deepEqual(diagnostics,[{source:'xray'},{},{id:'two',scope:'awg'}]);
 await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await nodes.innerText(),/через AWG не подтверждена/);
 await p.locator('#dns-targets-load').click();await nodes.getByText(/Нет добавленных/).waitFor();
 await p.evaluate(()=>{locale='en';applyLang()});assert.match(await nodes.innerText(),/No nodes yet/);
 await p.locator('#dns-targets-load').click();await nodes.getByText(/Node list unavailable/).waitFor();
 await p.evaluate(()=>{locale='ru';applyLang()});assert.match(await nodes.innerText(),/Список нод недоступен/);
 await p.evaluate(()=>{locale='en';applyLang()});assert.equal(diagnostics.length,5);
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
 await p.evaluate(()=>show('dash'));
 await p.waitForFunction(()=>!loadDash.pending);
 const link=p.locator('#doctor-results button').filter({hasText:/Check master DNS/});
 const render=checks=>p.evaluate(rows=>{
   lastDoctor={checks:rows,ts:Date.now()/1000};renderDoctorDetails();
   document.getElementById('doctor-results').classList.remove('hidden');
 },checks);
 const node={id:'node_test_paths',node_id:'test',code:'paths',status:'warn'};
 await render([{id:'cert_renewal',status:'warn'},{...node,status:'ok'}]);
 assert.equal(await link.count(),0);
 await render([node,{...node,id:'node_other_ssh',node_id:'other',code:'ssh',status:'error'}]);
 assert.equal(await link.count(),1);
 await link.click();
 assert.ok(await button.isVisible());assert.equal(posts.length,2);
 await p.setViewportSize({width:1280,height:800});
 await p.evaluate(()=>{expertMode=true;applyExpert()});
 await group.getByText('Subscription DNS',{exact:true}).click();
 await p.locator('#section-slot #route-dns').waitFor();
 assert.deepEqual(posts,[['POST','{}',''],['POST','{}','']]);assert.deepEqual(errors,[]);
 } finally {await browser.close()}
 })().catch(e=>{console.error(e);process.exitCode=1});`)
	cmd.Stdin = &buf
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("server DNS UI: %v %s", err, out)
	}
}

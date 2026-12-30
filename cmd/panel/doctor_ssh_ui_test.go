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

func TestDoctorSSHOfferUI(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 const id='ssh_fallback',row={id,status:'warn',fixable:true},screenVisit=1;
 const peer='2001:db8::9',key='PRIVATE',port=49212;
 let state='legacy',questions=[],reads=[],allow=false,change=()=>{},notices=[];
 const toast=text=>notices.push(text),runDoctor=async()=>{};
 const askPanel=async text=>{questions.push(text);change();return allow};
 const fetchWithTimeout=async(url,opt)=>{
   if(opt.method==='POST'){posts++;return new Response('',{status:409})}
   reads.push([url,opt.cache,opt.redirect]);return Response.json({state,port,peer,key});
 };
 (async()=>{
 for(const c of [{...row,id:'ssh_primary'},{...row,node_id:'node'},{...row,fixable:false},{...row,status:'ok'}]){
   assert.doesNotMatch(render(c),/doctorFix\(/);await click(c);
 }
 assert.equal(reads.length,0);
 for(locale of ['ru','en']){
   const html=render(row);assert.match(html,/data-expert/);
   assert.match(html,locale==='ru'?/Настроить безопасный доступ SSH/:/Set up secure SSH access/);
   expertMode=false;await click(row);expertMode=true;
   await click(row);const q=questions.at(-1);
   assert.ok(q.includes(peer)&&q.includes(port)&&q.includes('22')&&!q.includes(key));
   assert.doesNotMatch(q,/ssh-confirm|ssh -o|root@HOST/);
   assert.match(q,locale==='ru'?/Сейчас.*публичн.*После.*публичн/s:/Now.*public.*After.*public/s);
   assert.match(q,/5 /);assert.doesNotMatch(q,locale==='en'?/[а-яё]/iu:/Never/);
 }
 assert.equal(questions.length,2);assert.equal(reads.length,2);allow=true;
 for(state of ['manual','unknown','ready','pending'])await click(row);
 assert.equal(questions.length,2);state='legacy';
 change=()=>expertMode=false;await click(row);expertMode=true;
 change=()=>lastDoctor.checks=[];await click(row);
 assert.equal(posts,0);change=()=>{};render(row);await Promise.all([click(row),click(row)]);
 assert.equal(posts,1);assert.match(notices.at(-1),/not started/);assert.ok(reads.every(([url,c,r])=>url===BASE+'/api/doctor/ssh'&&c==='no-store'&&r==='error'));
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorSSHReceiptUI(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+uiFunctionBetween(t, "async function confirmedApplyResult(", "async function openNodeHub(")+`
 const row={id:'ssh_fallback',status:'warn',fixable:true},screenVisit=2;
 const peer='192.0.2.9',key='PRIVATE',port=49212,job={id:'@ssh',kind:'ssh',job_id:'one'};
 let now,mode,notice,reads,polls,body,refresh,requests,waiting;
 Date.now=()=>now;const setTimeout=(fn,ms)=>{now+=ms;fn()};
 box.classList={contains:()=>false};
 const toast=(text,ok=true)=>notice={text,ok},askPanel=async()=>true;
 const runDoctor=async()=>{refresh++;if(mode==='foreign')await resumeDoctorSSH()};
 const bad=()=>new Response('<html>PRIVATE</html>',{headers:{'Content-Type':'text/html'}});
 const fetchWithTimeout=async(url,opt)=>{
   requests.push([url,opt.cache,opt.redirect]);
   if(opt.method==='POST'){
     posts++;body=JSON.parse(opt.body);
     if(mode==='lost')throw Error('PRIVATE');
     if(mode==='oktype')return Response.json({...job,ok:'true'},{status:202});
     if(mode==='echo')return Response.json({...job,job_id:key},{status:202});
     if(mode==='html')return bad();
     if(mode==='json')return new Response('PRIVATE',{status:202});
     return Response.json({...job,kind:mode==='ack'?'doctor':'ssh'},{status:mode==='http'?200:202});
   }
   reads++;if(reads>1&&mode==='proxy')return bad();
   if(reads>1&&mode==='slow'&&now<298000){
     const pending={state:'pending',port,peer};
     return Response.json([{state:'unknown'},{state:'legacy',port,peer,key},
       {...pending,port:port+1},{...pending,peer:'192.0.2.2'},pending][reads-2]);
   }
   if(reads>1&&mode==='failed')return Response.json({state:'pending',port,peer});
   if(reads>1&&mode==='foreign')return Response.json({state:'pending',port,peer:'192.0.2.2'});
   return Response.json(reads===1?{state:'legacy',port,peer,key}:
    {state:mode==='rollback'?'legacy':'ready',port:mode==='port'?port+1:port,peer:mode==='peer'?'192.0.2.2':peer});
 };
 const fetch=async(url,opt)=>{
   polls++;waiting.push(box.textContent);requests.push([url,opt.cache]);
   if(mode==='status')return bad();
   const failed=mode==='failed'||mode==='foreign';
   if(failed&&polls>1)return Response.json({...job,status:'error',done:true,error:'PRIVATE'});
   const pending=mode==='timeout'||failed||now<298000&&mode==='slow';
   return Response.json({...job,job_id:mode==='stale'?'other':'one',kind:mode==='kind'?'doctor':'ssh',
     status:pending?'pending':'applied',done:!pending&&mode!=='early'});
 };
 (async()=>{
 for(mode of ['slow','failed','foreign','oktype','echo','lost','html','json','ack','http','status','stale','kind','early','timeout','proxy','rollback','port','peer']){
   now=reads=posts=polls=refresh=0;requests=[];waiting=[];notice=null;render(row);await click(row);
   assert.equal(posts,1,mode);assert.equal(refresh,1,mode);assert.deepEqual(body,{confirm:true,key,port,peer});
   assert.equal(notice?.ok,mode==='slow',mode);assert.doesNotMatch(notice.text,/PRIVATE|html/i);
   if(mode==='slow'){
     for(const text of waiting.slice(0,5)){
       assert.doesNotMatch(text,/ssh-confirm|ssh -o|root@HOST/);assert.match(text,/подготов|готовим/i);
     }
     assert.equal(reads,7);assert.ok(now>=298000);assert.match(waiting[5],/ControlMaster=no/);
     assert.ok(waiting.at(-1).includes(peer)&&waiting.at(-1).includes(port)&&waiting.at(-1).includes('xkit-panel ssh-confirm'));
   }
   if(mode==='failed'){assert.equal(polls,2);assert.match(waiting[1],/ssh-confirm/);}
   if(mode==='foreign'){assert.equal(polls,2);assert.doesNotMatch(waiting.join(''),/ssh-confirm/);}
   assert.equal(box.textContent||'','',mode);
   if(['oktype','echo','lost','html','json','ack','http'].includes(mode))assert.equal(polls,0,mode);
   assert.ok(requests.every(([url,c,r])=>c==='no-store'&&(url===BASE+'/api/doctor/ssh'&&r==='error'||url===BASE+'/api/nodes/apply-status?id=%40ssh&job_id=one')));
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorSSHBrowser(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("set XKIT_UI_CHROMIUM to a Chromium executable")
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
   const page=await browser.newPage({viewport:{width:320,height:820},serviceWorkers:'block'});
   page.setDefaultTimeout(4500);
   const errors=[],posts=[],peer='2001:db8:abcd:9876:1234:4321:1122:3344',port=49212,key='PRIVATE';
   const job={id:'@ssh',kind:'ssh',job_id:'one'};
   let state='legacy',leak=false;
   const checks=()=>[{id:'ssh_primary',status:'warn'},{id:'ssh_fallback',status:'warn',fixable:state==='legacy'}];
   const fixture=k=>({nodes:[],dashboard:{nodes:[],doctor:{checks:checks(),ts:1}},'settings?key=expert_mode':{value:'1'},'setup-status':{complete:true}}[k]||{});
   page.on('pageerror',e=>errors.push(e.message));
   page.on('console',m=>{if(m.text().includes(peer)||m.text().includes(key))leak=true});
   await page.route('**/*',async route=>{
     const req=route.request(),u=new URL(req.url()),q=u.searchParams,k=u.pathname.replace('/lab/api/','');
     if(decodeURIComponent(req.url()).includes(peer)||req.url().includes(key))leak=true;
     if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
     const send=(json,status=200)=>route.fulfill({status,json});
     if(k==='panel-snapshot')return send({results:q.getAll('read').map(x=>({status:200,body:fixture(x)}))});
     if(k==='doctor')return send(checks());
     if(k==='nodes/apply-status')return send({...job,status:'pending',done:false});
     if(k.startsWith('doctor/')&&req.method()==='POST'){
       posts.push(k);state='unknown';return send({...job,status:'pending'},202);
     }
     if(k==='doctor/ssh')return send({state,port,peer,key:state==='legacy'?key:''});
     return send(fixture(k+u.search));
   });
   await page.goto('https://panel.invalid/lab/');await page.waitForFunction(()=>expertMode);
   const toggle=page.locator('#dash-doc-toggle'),steps=page.locator('#doctor-ssh-steps');
   const fits=()=>page.evaluate(()=>document.documentElement.scrollWidth===innerWidth);
   await toggle.click();const btn=page.locator('button[data-id=ssh_fallback]');await btn.click();
   assert.equal(await page.locator('dialog.decision input').count(),0);
   assert.ok((await page.locator('#decision-message').textContent()).includes(peer));
   await page.keyboard.press('Escape');assert.equal(posts.length,0);await btn.click();
   await page.locator('dialog.decision .accept').waitFor();
   const preparing=page.waitForResponse(r=>r.url().endsWith('/api/doctor/ssh')&&r.request().method()==='GET');
   await page.locator('dialog.decision .accept').click();
   assert.equal((await (await preparing).json()).state,'unknown');
   await steps.getByText(/подготов|готовим/i).waitFor();
   assert.doesNotMatch(await steps.textContent(),/ssh-confirm|ssh -o|root@HOST/);
   assert.ok(await btn.isHidden());assert.ok(await fits());
   state='pending';await steps.getByText(/xkit-panel ssh-confirm/).waitFor();
   assert.ok(await fits());await toggle.click();await toggle.click();await steps.waitFor();
   await page.reload();await page.waitForFunction(()=>expertMode);
   await page.evaluate(()=>{toggleTheme();toggleLang()});await toggle.click();
   await steps.getByText(/second SSH session/).waitFor();
   assert.ok((await steps.textContent()).includes(peer));assert.ok(await fits());
   assert.equal(await btn.count(),0);assert.deepEqual(posts,['doctor/ssh']);
   state='manual';await toggle.click();await toggle.click();
   await page.waitForFunction(()=>!document.getElementById('doctor-ssh-steps').textContent);
   assert.ok(await page.evaluate(([peer,key])=>[peer,key].every(s=>!JSON.stringify([history.state,localStorage,sessionStorage]).includes(s)),[peer,key]));
   assert.deepEqual(errors,[]);assert.equal(leak,false);
 }finally{await browser.close()}
 })().catch(e=>{console.error(e);process.exit(1)})`)
	cmd.Stdin = &buf
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SSH UI: %v\n%s", err, output)
	}
}

func TestDoctorSSHGuide(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		data, err := webFS.ReadFile("web/guide/" + lang + ".md")
		if err != nil {
			t.Fatal(err)
		}
		for topic, command := range map[string]string{"doctor": "xkit-panel ssh-confirm", "security": "/var/lib/xkit-ssh/xkit-panel ssh-confirm"} {
			_, section, _ := strings.Cut(string(data), "<!-- "+topic+" -->")
			section, _, _ = strings.Cut(section, "\n### ")
			for _, term := range []string{"`" + command + "`", "ControlMaster=no", "-S none", "root", "22", "IP", "5 "} {
				if !strings.Contains(section, term) {
					t.Errorf("%s: %s guide lacks %q", lang, topic, term)
				}
			}
		}
	}
}

func TestDoctorSSHLanguage(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "const checkLabels={", "async function nodeCheck(id){")+uiFunctionBetween(t, "function doctorTitle(", "function doctorMasterAction(")+`
 const assert=require('node:assert/strict'),tr=(a,b)=>locale==='en'?b:a;
 let locale='en';
 for(const line of ['UFW разрешает вход только с одного адреса','UFW разрешает вход с любого адреса',
   'Ожидается подтверждение входа по SSH','Изменение доступа ещё не завершено','Доступ настроен вручную',
   'Резервным доступом панель не управляет','Не удалось проверить основной вход','Не удалось проверить резервный вход']){
   locale='ru';assert.equal(checkText(line),line);locale='en';assert.doesNotMatch(checkText(line),/[а-яё]/iu);
 }
 for(locale of ['ru','en']){
   assert.match(doctorTitle({id:'ssh_primary',name:'SSH · основной порт 49212/TCP'}),/49212/);
   assert.match(doctorTitle({id:'ssh_fallback'}),/22/);
 }`)
}

func TestDoctorSSHConcurrentRead(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 const screenVisit=3,row={id:'ssh_fallback',status:'warn',fixable:true};
 let reads=0,resolve,questions=0;
 const askPanel=async()=>{questions++;return false},toast=()=>{};
 const fetchWithTimeout=async()=>{reads++;return new Promise(done=>resolve=done)};
 box.classList={contains:()=>false};
 (async()=>{
   render(row);const opening=resumeDoctorSSH(),preview=click(row);
   assert.equal(reads,1);resolve(Response.json({state:'legacy',port:49212,peer:'192.0.2.9',key:'test'}));
   await Promise.all([opening,preview]);assert.equal(questions,1);
   const fresh=click(row);assert.equal(reads,2);
   resolve(Response.json({state:'pending',port:49212,peer:'192.0.2.9'}));await fresh;
   assert.equal(questions,1);assert.match(box.textContent,/xkit-panel ssh-confirm/);
   await Promise.resolve();assert.equal(doctorRepairs.size,0);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

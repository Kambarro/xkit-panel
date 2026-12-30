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

func coverUIJS(t *testing.T) string {
	t.Helper()
	return uiEscapingFunction(t) + uiHintJS(t) + uiFunctionBetween(t, "const protoLabel=", "function awgRow(") +
		uiFunctionBetween(t, "async function confirmedApplyResult(", "async function openNodeHub(") + `
 const assert=require('node:assert/strict'),BASE='/lab',location={port:''},list={},document={getElementById:()=>list};
 let locale='ru',expertMode=true;
 const tr=(a,b)=>locale==='en'?b:a,applyExpert=()=>{},actionTile=()=>'',awgRow=()=>'',tgRows=()=>'';
 const tag='hy2 &+д',port=9443;
 `
}

func TestInboundCoverCards(t *testing.T) {
	runUIJavaScript(t, coverUIJS(t)+`
 const rows=[{tag,port,protocol:'hysteria2',enabled:true},{tag:'second',port:8443,protocol:'hysteria',enabled:true},
   {tag:'disabled',port:8888,protocol:'hysteria2',enabled:false},{tag:'other',port:443,protocol:'vless',enabled:true}];
 const fetch=async url=>Response.json(url.endsWith('/inbounds')?rows:null);
 (async()=>{
 for(locale of ['ru','en']){
   await loadProtocols();const html=list.innerHTML;
   assert.equal((html.match(/data-expert[^>]+ontoggle="[^"\n]*loadCover\(/g)||[]).length,2);
   assert.match(html,/data-tag="hy2 &amp;\+д" data-port="9443"/);
   assert.match(html,locale==='ru'?/Дополнительный HTTPS-сайт на порту Hysteria2/:/Additional HTTPS site on the Hysteria2 port/);
   assert.match(html,/UDP.*Salamander/);assert.match(html,/TCP 9443/);assert.match(html,/TCP 8443/);
   assert.doesNotMatch(html,/TCP (8888|443)\b/);
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestInboundCoverApply(t *testing.T) {
	runUIJavaScript(t, coverUIJS(t)+`
 const box={isConnected:true,set textContent(s){this.innerHTML=s;this.btn=null},querySelector(){return this.innerHTML.includes('<button')?(this.btn={}):null}};
 let first,after,mode,now=0,questions=[],calls=[],notice,button,posts;
 Date.now=()=>now;const setTimeout=(fn,ms)=>{now+=ms;fn()};
 const toast=(text,ok=true)=>notice={text,ok},loadFirewall=()=>{},askPanel=async q=>{
   questions.push(q);if(mode==='expire')now+=300000;if(mode==='simple')expertMode=false;
   if(mode==='leave')box.isConnected=false;if(mode==='via')location.port='8443';return mode!=='cancel';
 };
 const route=BASE+'/api/inbounds/cover';
 const fetch=async(url,opt)=>{
   calls.push([url,opt]);
   if(opt.method==='POST'){
     posts++;
     if(mode==='html')return new Response('PRIVATE',{status:202,headers:{'Content-Type':'text/html'}});
     if(mode==='busy')return new Response('PRIVATE',{status:409});
     return Response.json({status:'pending',id:'@cover',job_id:'one'},{status:202});
   }
   if(url.includes('apply-status'))return Response.json({id:'@cover',kind:mode==='kind'?'doctor':'cover',job_id:mode==='stale'?'other':'one',status:'applied',done:mode!=='early'});
   return Response.json(posts?after:first);
 },fetchWithTimeout=fetch;
 const start=async (d,via='')=>{
   first=d;questions=[];calls=[];posts=0;notice=null;box.btn=null;box.isConnected=true;location.port=via;expertMode=true;
   await loadCover(box,d.tag,d.port);
   assert.equal(calls.length,1);assert.equal(calls[0][0],route+(d.tag?'?tag='+encodeURIComponent(d.tag):'?legacy=1'));
   assert.equal(calls[0][1].cache,'no-store');assert.doesNotMatch(box.innerHTML,/PRIVATE/);
   return box.btn?.onclick;
 };
 (async()=>{
 assert.equal(typeof loadCover,'function','the expert disclosure must read the cover offer');
 const off={tag,port,state:'off',enabled:false,available:true,key:'PRIVATE'},legacy={...off,tag:'',port:8443,state:'legacy'};
 for(const row of [legacy,off,{...off,enabled:true,state:'ready'},{...off,enabled:true,state:'missing'},{...off,enabled:true,state:'unknown'}]){
   for(const change of [{available:false},{key:' '},{state:'inactive'},{enabled:null}])assert.equal(await start({...row,...change}),undefined);
   if(!row.enabled)assert.equal(await start({...row,state:'unknown'}),undefined);
   if(row.state==='unknown'){
     assert.equal(typeof await start(row),'function','allow withdrawal only');
     assert.match(box.innerHTML,/Завершить отключение/);assert.doesNotMatch(box.innerHTML,/Сайт включён/);
   }
   for(mode of ['cancel','simple','expire','leave',...(row.tag?[]:['via'])]){
     const click=await start(row);await click();assert.equal(posts,0,mode);assert.equal(questions.length,1);
   }
   for(mode of ['ok','html','busy','kind','stale','early','port','tag','enabled','state']){
     const enabled=!!row.tag&&!row.enabled;
     after={...row,enabled,state:enabled?'ready':'off'};
     if(mode==='port')after.port++;if(mode==='tag')after.tag+='other';if(mode==='enabled')after.enabled=!enabled;if(mode==='state')after.state='missing';
     const click=await start(row);await Promise.all([click(),click()]);
     assert.equal(posts,1,mode);assert.equal(questions.length,1);assert.match(questions[0],new RegExp('TCP '+row.port));
     assert.match(questions[0],row.tag?/nginx.*UDP/s:/панел.*подпис.*TGWeb/is);
     assert.equal(calls[1][0],route);assert.deepEqual(JSON.parse(calls[1][1].body),{tag:row.tag,port:row.port,enabled,key:row.key,confirm:true});
     if(mode==='ok'){
       assert.deepEqual(calls.map(c=>c[0]),[calls[0][0],route,BASE+'/api/nodes/apply-status?id=%40cover&job_id=one',calls[0][0]]);
       assert.equal(calls[3][1].cache,'no-store');
     }
     assert.equal(notice.ok,mode==='ok',mode);assert.doesNotMatch(notice.text+box.innerHTML,/PRIVATE/);
   }
 }
 mode='ok';after={...off,state:'unknown',available:false,key:''};
 await (await start({...off,enabled:true,state:'unknown'}))();
 assert.equal(posts,1);assert.equal(JSON.parse(calls[1][1].body).enabled,false);
 assert.match(notice.text,/Выбор сайта снят/);assert.doesNotMatch(box.innerHTML,/<button/);
 assert.equal(await start(legacy,'8443'),undefined);assert.match(box.innerHTML,/8443/);
 assert.equal(await start({...legacy,state:'off'}),undefined);
 expertMode=false;calls=[];await loadCover(box,tag,port);assert.equal(calls.length,0);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestInboundCoverFirewall(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function loadFirewall(", "async function syncFirewall(")+`
 const assert=require('node:assert/strict'),tr=r=>r,BASE='',el={},document={getElementById:id=>el[id]??={isConnected:true}};
 const calls=[],loadCover=(...args)=>calls.push(args),expertMode=true;
 const fetchWithTimeout=async()=>Response.json({status:'active',needed:[]});
 (async()=>{
 await loadFirewall();assert.deepEqual(calls,[[el['fw-legacy'],'',8443]]);
 await loadFirewall(false);assert.equal(calls.length,1);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestInboundCoverLifecycle(t *testing.T) {
	runUIJavaScript(t, coverUIJS(t)+uiFunctionBetween(t, "async function openEditProtocol(", "let expertMode=false;")+uiFunctionBetween(t, "async function toggleProtocol(", "async function openAddProtocol(")+`
 let posts=[],questions=[],allow=false,html,protocol='hysteria';
 const modal=h=>html=h,closeModal=()=>{},toast=()=>{},askPanel=async q=>{questions.push(q);return allow};
 const fetch=async(url,opt)=>{
   if(opt?.method==='POST'){posts.push(JSON.parse(opt.body));return Response.json({ok:true})}
   if(url.includes('/get?'))return Response.json({tag,port,protocol,enabled:true,network:'hysteria',security:'tls',cover_id:'edit-snapshot'});
   return Response.json([]);
 };
 const FormData=class {get(k){return k==='port'?'5443':k==='network'?'hysteria':''}};
 (async()=>{
 for(locale of ['ru','en']){
   await openEditProtocol(tag);assert.match(html,/data-cover-port="9443"/);assert.match(html,/Salamander/);
   assert.match(html,/data-cover-id="edit-snapshot"/);
   const e={preventDefault(){},target:{dataset:{coverPort:'9443',coverId:'edit-snapshot'},isConnected:true}};
   const input={checked:false,dataset:{publication:'list-snapshot'}};questions=[];posts=[];allow=false;
   await saveEditProtocol(e,tag);await toggleProtocol(tag,false,port,input);await deleteProtocol(tag,port);
   assert.equal(posts.length,0);assert.equal(input.checked,true);assert.equal(questions.length,3);
   for(const q of questions)assert.match(q,/TCP 9443/);assert.match(questions[0],/5443/);
   allow=true;await saveEditProtocol(e,tag);assert.equal(posts.length,1);assert.equal(posts[0].port,5443);
   assert.ok(!('key' in posts[0])&&!('enabled' in posts[0]));
   assert.equal(posts[0].original_port,port);assert.equal(posts[0].cover_id,'edit-snapshot');
   const pending=toggleProtocol(tag,false,String(port),input);input.dataset.publication='replacement';await pending;
   await deleteProtocol(tag,String(port),'list-snapshot');
   assert.deepEqual(posts.slice(1),[{tag,enabled:false,original_port:port,cover_id:'list-snapshot'},{tag,original_port:port,cover_id:'list-snapshot'}]);
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestInboundCoverBrowser(t *testing.T) {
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
   page.setDefaultTimeout(5500);
   const errors=[],posts=[],reads=[],tag='hy&2',port=5443;
   const job={id:'@cover',kind:'cover',job_id:'one'};
   let publication='',unknown=false;
   const mutations=[];
   const inbound=()=>({tag,port,protocol:'hysteria2',enabled:true,clients:1,network:'hysteria',security:'tls',cover_id:publication});
   const fixture=k=>({inbounds:[inbound()],
     nodes:[],dashboard:{nodes:[]},firewall:{needed:[],status:'active'},'settings?key=expert_mode':{value:'1'},'setup-status':{complete:true}}[k]||{});
   page.on('pageerror',e=>errors.push(e.message));
   await page.route('**/*',async route=>{
     const req=route.request(),u=new URL(req.url()),q=u.searchParams,k=u.pathname.replace('/lab/api/','');
     if(u.pathname==='/lab/')return route.fulfill({contentType:'text/html',body:html});
     const send=(json,status=200)=>route.fulfill({status,json});
     if(k==='panel-snapshot')return send({results:q.getAll('read').map(x=>({status:200,body:fixture(x)}))});
     if(k==='nodes/apply-status')return send({...job,status:'applied',done:true});
     if(k==='inbounds/get')return send(inbound());
     if(['inbounds/delete','inbounds/toggle','inbounds/update'].includes(k)){
       mutations.push(req.postDataJSON());return send({error:'stale'},409);
     }
     if(k==='inbounds/cover'){
       if(req.method()==='POST'){
         const body=req.postDataJSON();posts.push(body);publication=body.enabled?'publication-one':'';
         return send({...job,status:'pending'},202);
       }
       if(q.has('legacy'))return send({tag:'',port:8443,state:'legacy',enabled:false,available:true,key:'test-legacy'});
       reads.push(q.get('tag'));
       return send({tag,port,available:!!publication||!unknown,key:'test-offer',enabled:!!publication,state:unknown?'unknown':publication?'ready':'off'});
     }
     return send(fixture(k+u.search));
   });
   await page.goto('https://panel.invalid/lab/');await page.waitForFunction(()=>expertMode);
   await page.evaluate(()=>show('protocols'));
   const details=page.locator('#protocols-list details[data-expert]');await details.locator('summary').click();
   const btn=details.locator('button');await btn.click();await page.locator('dialog.decision .cancel').click();
   assert.equal(posts.length,0);await btn.click();await page.locator('dialog.decision .accept').click();
   await details.getByText('Отключить сайт',{exact:true}).waitFor();
   assert.deepEqual(reads,[tag,tag]);assert.deepEqual(posts,[{tag,port,enabled:true,key:'test-offer',confirm:true}]);
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth===innerWidth));
   const accept=page.locator('dialog.decision .accept');
   const row=page.locator('#protocols-list > div').first();
   await row.locator('.action-trash').click();publication='publication-two';await accept.click();
   await row.locator('input[data-publication="publication-two"]').waitFor({state:'attached'});
   assert.deepEqual(mutations,[{tag,original_port:port,cover_id:'publication-one'}]);
   await row.locator('label:has(input[data-publication])').click();publication='publication-three';await accept.click();
   await row.locator('input[data-publication="publication-three"]').waitFor({state:'attached'});
   assert.deepEqual(mutations[1],{tag,enabled:false,original_port:port,cover_id:'publication-two'});
   await row.locator('.action-settings').click();
   const form=page.locator('form[data-cover-id="publication-three"]');
   await form.locator('input[name=port]').fill('6443');await form.locator('button[type=submit]').click();
   publication='publication-four';const saved=page.waitForResponse(r=>r.url().endsWith('/inbounds/update'));
   await accept.click();await saved;
   assert.equal(mutations.length,3);assert.equal(mutations[2].cover_id,'publication-three');
   assert.equal(mutations[2].original_port,port);assert.equal(mutations[2].port,6443);
   await form.locator('button[type=button]').last().click();
   unknown=true;await details.locator('summary').click();
   const finish=details.getByText('Завершить отключение',{exact:true});
   await finish.click();await page.locator('dialog.decision .cancel').click();assert.equal(posts.length,1);
   await finish.click();await accept.click();await details.getByText(/Изменение сейчас недоступно/).waitFor();
   assert.deepEqual(posts[1],{tag,port,enabled:false,key:'test-offer',confirm:true});
   assert.equal(await details.locator('button').count(),0);
   assert.ok(await page.evaluate(()=>!/test-offer|publication-/.test(JSON.stringify([history.state,localStorage,sessionStorage]))));
   await page.evaluate(()=>show('settings'));await page.locator('[data-group=server] > summary').click();
   await page.locator('#fw-legacy button').click();assert.match(await page.locator('#decision-message').textContent(),/TGWeb/);
   await page.locator('dialog.decision .cancel').click();assert.equal(posts.length,2);
   await page.evaluate(()=>toggleLang());await page.locator('#fw-legacy').getByText('Remove old TCP 8443 rule',{exact:true}).waitFor();
   assert.deepEqual(errors,[]);
 }finally{await browser.close()}
 })().catch(e=>{console.error(e);process.exit(1)})`)
	cmd.Stdin = &buf
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cover UI: %v\n%s", err, output)
	}
}

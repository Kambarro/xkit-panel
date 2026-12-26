package main

import "testing"

// Run the actual updater with a per-tab session and a scripted API, without a panel or network.
func runPanelRouteUI(t *testing.T, test string) {
	t.Helper()
	updater := uiFunctionBetween(t, "async function quickPanelUpdate(", "async function runDoctor(")
	closeModal := uiFunctionBetween(t, "function closeModal(){", "function toast(")
	runUIJavaScript(t, updater+uiEscapingFunction(t)+closeModal+`
const assert=require('node:assert/strict'),BASE='/p',api=BASE+'/api/system/panel-update';
let locale='en',ids,progress,posts,reloads,clicks,clock,reply,stored;
const sessionStorage={setItem:(k,v)=>stored=v,getItem:k=>stored,removeItem:k=>stored=null};
const setTimeout=fn=>{clock+=1000;fn()};Date.now=()=>clock;
const location={reload:()=>reloads++};
function element(){return {style:{},after(el){ids[el.id]=el},remove(){delete ids[this.id]},
 set innerHTML(v){throw Error('unexpected HTML: '+v)}}}
const document={getElementById:id=>ids[id],createElement:element};
function modal(){progress=element();ids={'panel-update-progress':progress,modal:{querySelector:()=>null,close(){},remove(){ids={}}}}}
function reset(){modal();posts=[];reloads=clicks=clock=0;stored=null}
const askPanel=async()=>{clicks++;return true};
const versions=['2.1.0','2.1.2','2.1.4-dev.1'];
function step(i){return {version:versions[i],channel:i===2?'dev':'main',
 route:{target:versions[2],channel:'dev',steps:versions.slice(i),id:'route-'+i}}}
function job(i){return {...step(i),job_id:'job-'+i,commit:'commit-'+i}}
const fetch=async(url,opt={})=>{
 const [path,query]=(url===BASE+'/api/health'?'health':url.slice(api.length)||'download').split('?');
 if(opt.method==='POST')posts.push([path,opt.body&&JSON.parse(opt.body),opt.headers?.['Content-Type']]);
 const data=reply(path,query);
 if(path==='/result'&&query&&data?.status==='applied')return Response.json({continuation_ready:true,...data});
 return data instanceof Response?data:Response.json(data);
};
const start=()=>startPanelDownload('dev',versions[2],locale==='en');
async function confirmInstall(){const b=ids['panel-update-install'];assert.ok(b&&!b.disabled,'missing confirmation: '+progress.textContent);clicks++;await b.onclick()}
reset();
(async()=>{`+test+`})().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestPanelRouteOneConfirmationAcrossCheckpoints(t *testing.T) {
	runPanelRouteUI(t, `
 let i=-1;const calls=[];
 reply=(path,query)=>{
   calls.push(query?path+'?'+query:path);
   if(path==='download')return {ok:true,...step(++i)};
   if(path==='/status')return {status:'ready',backup_encrypted:true,...step(i)};
   if(path==='/install')return {ok:true,...job(i)};
   if(path==='/result')return {status:'applied',...job(i)};
   if(path==='health')return {panel:'ok',...job(i)};
 };
 await start();
 assert.equal(posts.length,1);assert.equal(clicks,0);
 assert.ok(progress.textContent.includes(versions.join(' → ')),progress.textContent);
 assert.match(progress.textContent,/Recovery/); assert.match(progress.textContent,/парол|password/i);
 await confirmInstall();
 assert.equal(clicks,1);assert.equal(reloads,1,progress.textContent);
 assert.deepEqual(calls,versions.flatMap((v,k)=>['download','/status','/install',
   k===2?'/result':'/result?continue_to='+versions[2]+'&job_id=job-'+k,'health']));
 assert.deepEqual(posts,versions.flatMap((version,k)=>[
   ['download',{tag:versions[2],channel:'dev',...(k?{after_job_id:'job-'+(k-1)}:{})},'application/json'],
   ['/install',{route_id:'route-'+k,version,channel:step(k).channel},'application/json']]));
 assert.equal(JSON.parse(stored).tag,versions[2]);assert.equal(JSON.parse(stored).done,true);
 `)
}

func TestPanelRouteWaitsForReceiptBeforeSingleContinuation(t *testing.T) {
	runPanelRouteUI(t, `
 const readiness=[undefined,false,'true',true],checks=[];
 let pending;
 reply=(path,query)=>{
   if(posts.length>2){pending=stored;throw Error('lost continuation response')}
   if(path==='/result'){
     checks.push([query,clock,posts.length]);
     return {...job(0),status:'applied',continuation_ready:readiness.shift()};
   }
   return {ok:true,...job(0),status:'ready',panel:'ok'};
 };
 await start();await confirmInstall();
 assert.deepEqual(checks,[1000,2000,3000,4000].map(ms=>['continue_to='+versions[2]+'&job_id=job-0',ms,2]));
 assert.equal(posts.length,3);assert.equal(posts[2][1].after_job_id,'job-0');
 assert.match(progress.textContent,/lost continuation response/);
 stored=pending;modal();await restoreUpdate();
 assert.match(progress.textContent,/not repeated/);assert.equal(posts.length,3);assert.equal(reloads,0);
 `)
}

func TestPanelRouteRejectsChangedSteps(t *testing.T) {
	runPanelRouteUI(t, `
 for(const [where,change] of [
   ['download',s=>s.ok='false'],['/install',s=>s.ok='false'],['/status',s=>s.ok=false],
   ['download',s=>s.route.target='2.1.2'],['download',s=>s.route.steps[1]=s.version],
   ['download',s=>s.route.steps[1]='<img onerror=alert()>'],['download',s=>s.channel='dev'],
   ['/status',s=>s.route.id='other'],['/status',s=>delete s.route],
   ['/status',s=>s.route.steps[1]='2.1.1'],['/status',s=>s.route.channel='main'],
   ['/install',s=>s.route.id='other'],['/install',s=>s.version='2.1.1'],['/install',s=>s.channel='dev'],
   ['next',s=>delete s.route],['next',s=>s.route.id=step(0).route.id],
   ['next',s=>Object.assign(s,step(0))],['next',s=>Object.assign(s,step(2))],
   ['next',s=>s.route.steps.splice(1,0,'2.1.3')]
 ]){
   reset();let i=-1;
   reply=path=>{
     if(path==='download')i++;
     const s=job(i);
     if((i===0&&path===where)||(where==='next'&&i===1&&path==='download'))change(s);
     return {ok:true,...s,status:path==='/result'?'applied':'ready',panel:'ok'};
   };
   await start();if(ids['panel-update-install'])await confirmInstall();
   assert.equal(posts.length,where==='next'?3:where==='/install'?2:1,where+': '+change);
   assert.match(progress.textContent,/Error: /);assert.equal(reloads,0);assert.equal(stored,null);
 }
 `)
}

func TestPanelRouteRequiresMatchingLiveBuild(t *testing.T) {
	runPanelRouteUI(t, `
 for(const [where,fields] of [
   ['/result',{job_id:'other'}],['/result',{version:'2.0.0'}],['/result',{target_version:'2.0.0'}],
   ['/result',{status:'installing'}],['/result',{commit:''}],['/result',{channel:''}],['/result',{channel:'dev'}],
   ['health',{panel:'offline'}],['health',{version:'2.0.0'}],['health',{channel:'dev'}],['health',{commit:'old'}]
 ]){
   reset();reply=path=>posts.length>2?{ok:false,error:'unexpected post'}:({ok:true,...job(0),status:path==='/result'?'applied':'ready',panel:'ok',
     ...(path===where?fields:{}),...(path==='health'&&fields.channel==='dev'?{channel:'dev'}:{})});
   await start();await confirmInstall();
   assert.equal(posts.length,2,where+JSON.stringify(fields));assert.equal(reloads,0);
   assert.match(progress.textContent,/not confirmed|Error/);
 }
 `)
}

func TestPanelRouteRefreshResumesOnlyConfirmedSteps(t *testing.T) {
	runPanelRouteUI(t, `
 const snapshots=[];let i=-1;
 reply=path=>{
   if(path==='download')i++;
   if(path==='/result'||path==='/status')snapshots.push({state:stored,i,path});
   return {ok:true,...job(i),status:path==='/result'?'applied':'ready',panel:'ok'};
 };
 await start();await confirmInstall();
 assert.equal(snapshots.length,6);
 const full=posts;
 for(const snap of snapshots.slice()){
   reset();stored=snap.state;i=snap.i;
   await restoreUpdate();
   if(i===0&&snap.path==='/status'){
     assert.equal(posts.length,0);await confirmInstall();
   }
   assert.equal(clicks,snap.i===0&&snap.path==='/status'?1:0);
   assert.deepEqual(posts,full.slice(snap.i*2+(snap.path==='/status'?1:2)),snap.path+': '+progress.textContent);
   assert.equal(reloads,1);
 }
 `)
}

func TestPanelRouteLostReceiptIsNotReplayed(t *testing.T) {
	runPanelRouteUI(t, `
 for(const failAt of [1,2,3,4]){
   reset();let pending,i=-1;
   reply=path=>{
     if(posts.length===failAt){pending=stored;throw Error('offline')}
     if(path==='download')i++;
     return {ok:true,...job(i),status:path==='/result'?'applied':'ready',panel:'ok'};
   };
   await start();if(failAt>1)await confirmInstall();
   assert.equal(posts.length,failAt);assert.match(progress.textContent,/offline/);
   await restoreUpdate();assert.equal(posts.length,failAt);
   // A reload between sending the request and receiving its reply must not replay it either.
   stored=pending;modal();await restoreUpdate();
   assert.equal(posts.length,failAt);assert.equal(reloads,0);
   assert.match(progress.textContent,/not repeated/);
 }
 `)
}

func TestPanelRouteBasicWaitsForConsentAndCloseStops(t *testing.T) {
	runPanelRouteUI(t, `
 locale='ru';versions[2]='2.1.4';
 for(const cancelAt of ['ready','/result','health']){
   reset();let checked=false;
   reply=path=>{
     if(!checked){checked=true;return {latest:versions[2],current:'2.0.0',update_available:true}}
     if(path===cancelAt)closeModal();
     const s=job(0);s.route.channel='main';
     return {...s,ok:true,status:path==='/result'?'applied':'ready',panel:'ok'};
   };
   await quickPanelUpdate();
   assert.equal(clicks,0,'no confirmation before ready');assert.equal(posts.length,1);
   assert.match(progress.textContent,/Маршрут.*2.1.0 → 2.1.2 → 2.1.4/);
   assert.match(ids['panel-update-install'].textContent,/все шаги/);
   if(cancelAt==='ready')closeModal();else await confirmInstall();
   assert.equal(stored,null);await restoreUpdate();
   assert.equal(posts.length,cancelAt==='ready'?1:2);assert.equal(reloads,0);
 }
 `)
}

func TestPanelRouteStopsOnRefusalAndRendersText(t *testing.T) {
	runPanelRouteUI(t, `
 const detail='<img src=x onerror=alert(1)>';
 for(locale of ['ru','en'])for(const failure of [1,2,3,4,'failed','rolled_back','download error','HTML']){
   reset();let i=-1;
   reply=path=>{
     if(posts.length===failure)return Response.json({ok:false,error:detail},{status:409});
     if(failure==='HTML'&&path==='/install')return new Response('<html>PRIVATE</html>',{status:502});
     if(path==='download')i++;
     if(i===1&&path==='/status'&&failure==='download error')return {status:'error',error:detail};
     if(i===1&&path==='/result')return {...job(i),status:failure,error:detail};
     return {ok:true,...job(i),status:path==='/result'?'applied':'ready',panel:'ok'};
   };
   await start();if(failure!==1)await confirmInstall();
   assert.equal(reloads,0);assert.equal(stored,null);await restoreUpdate();
   assert.match(progress.textContent,locale==='en'?/^Error: /:/^Ошибка: /);
   assert.ok(progress.textContent.includes(failure==='HTML'?'502':detail));assert.doesNotMatch(progress.textContent,/PRIVATE/);
   assert.equal(posts.length,typeof failure==='number'?failure:failure==='HTML'?2:failure==='download error'?3:4);
 }
 `)
}

func TestPanelRouteLegacyWithoutRoute(t *testing.T) {
	runPanelRouteUI(t, `
 reply=path=>({version:versions[0],channel:'main',ok:true,job_id:'j',status:path==='/result'?'applied':'ready',panel:'ok'});
 await startPanelDownload('main',versions[0],true);await confirmInstall();
 assert.equal(reloads,1);assert.deepEqual(posts,[['download',{channel:'main',tag:versions[0]},'application/json'],['/install',undefined,undefined]]);
 `)
}

func TestPanelRouteQuotaFailureCannotReplayAPost(t *testing.T) {
	runPanelRouteUI(t, `
 let i=-1,atPost;
 reply=path=>{
   if(path==='download')i++;
   if(i===1&&path==='/status')sessionStorage.setItem=()=>{throw Error('quota')};
   if(i===1&&path==='/install'){atPost=stored;throw Error('offline')}
   return {ok:true,...job(i),status:path==='/result'?'applied':'ready',panel:'ok'};
 };
 await start();await confirmInstall();assert.equal(posts.length,4);
 stored=atPost;await restoreUpdate();assert.equal(posts.length,4);assert.equal(reloads,0);
 `)
}

func TestPanelRouteShowsRemainingStablePathDuringVerificationAndInstall(t *testing.T) {
	runPanelRouteUI(t, `
 versions[2]='2.1.4';let i=-1,ready=false;
 const visible=[];
 reply=path=>{
   if(path==='download'){i++;ready=false}
   const s=job(i);s.channel=s.route.channel='main';
   if(path==='/status'&&!ready){ready=true;return {...s,status:'downloading',phase:'verifying'}}
   if(path==='/status'||path==='/install')visible.push([i,progress.textContent]);
   return {...s,ok:true,status:path==='/result'?'applied':'ready',panel:'ok'};
 };
 await startPanelDownload('main',versions[2],true);await confirmInstall();
 assert.equal(reloads,1);assert.equal(clicks,1);assert.equal(visible.length,6);
 for(const [k,text] of visible)assert.ok(text.includes(versions.slice(k).join(' → ')),text);
 `)
}

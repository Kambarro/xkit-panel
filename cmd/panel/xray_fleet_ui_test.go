package main

import "testing"

func runXrayFleetUI(t *testing.T, scenario string) {
	t.Helper()
	runUIJavaScript(t, uiEscapingFunction(t)+"\n"+uiFunctionBetween(t, "async function openXrayVersions(", "function escHtml(")+`
const assert=require('node:assert/strict'), BASE='/panel', window=globalThis;
let locale='ru',expertMode=true,ids={},prompts=[],accept=true,posts=[],reads=[],notices=[];
const tr=(ru,en)=>locale==='en'?en:ru, toast=(...a)=>notices.push(a),loadVersions=()=>{};
const askPanel=async msg=>{prompts.push(msg);return accept};
const storage=new Map(),sessionStorage={getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)};
const side={textContent:'1.0.0'};
const document={getElementById:id=>id==='xray-ver-side'?side:ids[id]};
function closeModal(){for(const el of Object.values(ids))el.isConnected=false;ids={}}
function modal(html){
  closeModal();
  const parse=s=>{
    for(const [,id] of s.matchAll(/ id="([^"]+)"/g))ids[id]=element();
    const current=s.match(/id="xray-current"[^>]*>([^<]*)/);
    if(current)ids['xray-current'].textContent=current[1];
  };
  const element=()=>({isConnected:true,checked:false,disabled:false,textContent:'',style:{},
    get innerHTML(){return this.html||''},set innerHTML(s){this.html=s;parse(s)}});
  parse(html);
}
const fields=()=>ids['xray-ver-body'],check=()=>ids['xray-fleet'],report=()=>ids['xray-progress'];
const choose=version=>fields().onclick({target:{dataset:{version}}});
const fleet={revision:'rev:1',nodes:[{id:'one',name:'<img src=x>',enabled:true},{id:'two',name:'OFF',enabled:false}]};
const versions={current:'1.0.0',pinned:'1.0.1',stable:['1.0.1','1.0.2'],beta:['1.0.3'],fleet};
const json=(obj,status=200)=>new Response(JSON.stringify(obj),{status,headers:{'Content-Type':'application/json'}});
const url=BASE+'/api/system/xray-fleet';
let reply=()=>json({},404);
async function fetch(path,opts={}){
  if(opts.method==='POST'){
    const body=JSON.parse(opts.body);posts.push({path,body});
    if(path===BASE+'/api/system/update')return json({ok:true,...body});
    return reply(path,body);
  }
  if(path===BASE+'/api/system/xray-versions')return json(versions);
  reads.push({path,opts});return reply(path);
}
const job=(body,status='pending',state='waiting')=>({job_id:body.job_id,version:body.version,status,done:status!=='pending',steps:[
  {id:'',master:true,name:'master',state:status==='pending'?'running':'current'},
  {id:'one',master:false,name:fleet.nodes[0].name,state},
  {id:'two',master:false,name:'OFF',state:'disabled'}]});
async function start(){await openXrayVersions();check().checked=true;check().onchange();return choose('1.0.2')}
const setTimeout=fn=>queueMicrotask(fn);
(async()=>{`+scenario+`
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestXrayFleetUIPicker(t *testing.T) {
	runXrayFleetUI(t, `
versions.stable.push("1.2.3' onclick='oops",'<img>');
await openXrayVersions();
assert.match(fields().innerHTML,/Обновить также включённые ноды/);
assert.doesNotMatch(fields().innerHTML,/checked|oops|<img>/);
check().checked=true;check().onchange();
assert.equal(ids['xray-beta'].hidden,true);
await choose('1.0.3');assert.equal(prompts.length,0);
accept=false;await choose('1.0.1');assert.equal(posts.length,0);
assert.match(prompts[0],/мастер/i);assert.match(prompts[0],/<img src=x>/);
assert.match(prompts[0],/OFF.*пропущен/);assert.match(prompts[0],/по очереди.*первой ошибк/i);
assert.match(prompts[0],/перезапуск/i);
await choose('1.0.2');assert.match(prompts.at(-1),/wire-format/);assert.equal(posts.length,0);
check().checked=false;check().onchange();assert.equal(ids['xray-beta'].hidden,false);
accept=true;await choose('1.0.3');assert.match(prompts.at(-2),/wire-format/);
assert.deepEqual(posts,[{path:BASE+'/api/system/update',body:{component:'xray',version:'1.0.3'}}]);
for(const missing of [undefined,{revision:'r',nodes:[]},{revision:'r',nodes:[fleet.nodes[1]]},{nodes:fleet.nodes}]){
  versions.fleet=missing;await openXrayVersions();assert(!check());assert.match(fields().innerHTML,/1.0.3/);
}
locale='en';versions.fleet=fleet;await openXrayVersions();assert.match(fields().innerHTML,/Also update enabled nodes/);
`)
}

func TestXrayFleetUIApply(t *testing.T) {
	runXrayFleetUI(t, `
let accepted,polls=0,stages=[];
reply=(path,body)=>{
  if(body){accepted=body;return json(job(body),202)}
  if(path===url)return json({},404);
  stages.push(report().innerHTML);
  return ++polls===1?json(job(accepted,'pending','running')):json(job(accepted,'applied','updated'));
};
await start();
assert.equal(posts.length,1);
assert.match(accepted.job_id,/^[0-9a-f]{32}$/);
assert.deepEqual(posts[0],{path:url,body:{version:'1.0.2',revision:'rev:1',confirm:true,job_id:accepted.job_id}});
assert.match(prompts[0],/wire-format/);assert.match(prompts[1],/OFF/);
assert.equal(polls,2);assert.match(stages[0],/ожидает/i);assert.match(stages[1],/обновляется/i);
for(const r of reads){assert.equal(r.opts.cache,'no-store');assert(r.opts.signal);assert.equal(r.opts.method||'GET','GET')}
assert(reads.slice(-2).every(r=>r.path===url+'?job_id='+accepted.job_id));
const result=report().innerHTML;
assert.match(result,/Мастер.*уже установлена/is);assert.match(result,/&lt;img src=x&gt;.*обновлен/is);
assert.match(result,/OFF.*пропущен/is);assert.match(result,/✓/);assert.doesNotMatch(result,/<img/);
`)
}

func TestXrayFleetUIStartRejected(t *testing.T) {
	runXrayFleetUI(t, `
const last=job({job_id:'a'.repeat(32),version:'1.0.1'},'applied','updated');
for(const [status,reason] of [[409,/занят|список нод/i],[400,/верси/i],[401,/войдите/i],[403,/администратор/i],[415,/формат/i],[503,/недоступ/i]]){
  const count=posts.length;
  reply=(path,body)=>body?new Response('SECRET <img>',{status}):json({},404);
  await start();
  assert(!openXrayVersions.pending && !storage.size,'rejected job persisted: '+status);
  assert(!fields().disabled);
  const message=ids['xray-start-error'].textContent;
  assert.match(message,/не запущено/i);assert.match(message,reason);
  assert.doesNotMatch(message+report().innerHTML,/SECRET|<img|не подтверждено|xray-recheck/);
  closeModal();reply=()=>json(last);await openXrayVersions();
  assert.equal(reads.at(-1).path,url);assert.match(report().innerHTML,/Последнее обновление.*1\.0\.1/);
  assert.equal(posts.length,count+1);
}
locale='en';
reply=(path,body)=>body?new Response('SECRET',{status:409}):path===url?json(last):json({},404);
await start();assert.match(ids['xray-start-error'].textContent,/not started/i);
assert.match(report().innerHTML,/Last update.*1\.0\.1/);
assert.equal(posts.length,7);
`)
}

func TestXrayFleetUIAmbiguousStart(t *testing.T) {
	runXrayFleetUI(t, `
for(const response of [new Response('SECRET',{status:503,headers:{'Content-Type':'text/html'}}),new Response('SECRET',{status:502})]){
  const count=posts.length;
  reply=(path,body)=>body?response:json({},404);
  await start();assert.equal(reads.at(-1).path,url+'?job_id='+posts[count].body.job_id);
  assert.match(report().innerHTML,/не подтверждено/);assert.doesNotMatch(report().innerHTML,/SECRET/);
  await ids['xray-recheck'].onclick();assert.equal(posts.length,count+1);
  assert(storage.size);closeModal();delete openXrayVersions.pending;storage.clear();
}
`)
}

func TestXrayFleetUILostResponseAndReopen(t *testing.T) {
	runXrayFleetUI(t, `
let sent;
reply=(path,body)=>{
  if(body){sent=body;throw Error('SECRET')}
  if(path===url)return json({},404);
  return new Response('SECRET',{headers:{'Content-Type':'application/json'}});
};
await start();
const exact=url+'?job_id='+sent.job_id;
assert.equal(reads.at(-1)?.path,exact);
assert.match(report().innerHTML,/не подтверждено/);assert.doesNotMatch(report().innerHTML,/SECRET|✓/);
closeModal();reply=()=>json(job({...sent,job_id:'a'.repeat(32)},'applied','updated'));
await openXrayVersions();assert.equal(reads.at(-1).path,exact);assert.doesNotMatch(report().innerHTML,/✓/);
closeModal();reply=()=>json({},404);
await openXrayVersions();assert.equal(reads.at(-1).path,exact);assert.match(report().innerHTML,/не подтверждено/);
reply=()=>json(job(sent,'applied','updated'));
await ids['xray-recheck'].onclick();assert.match(report().innerHTML,/✓/);
assert.equal(reads.at(-1).path,exact);assert.equal(posts.length,1);
closeModal();storage.clear();locale='en';let stage=0;
reply=()=>json(++stage===1?job(sent):job(sent,'error','rolled_back'));
await openXrayVersions();
assert.deepEqual(reads.slice(-2).map(r=>r.path),[url,exact]);
assert.match(report().innerHTML,/rolled back/);assert.doesNotMatch(report().innerHTML,/✓/);
assert.equal(posts.length,1);
`)
}

func TestXrayFleetUIReceipt(t *testing.T) {
	runXrayFleetUI(t, `
for(const state of ['waiting','running','failed','rolled_back','unconfirmed','changed','disabled','unknown']){
  const j={job_id:'b'.repeat(32),version:'1.0.2'};
  reply=(path,body)=>{
    if(body){Object.assign(j,body);return json(job(body),202)}
    if(path===url)return json({},404);
    return json(job(j,'applied',state));
  };
  await start();assert.match(report().innerHTML,/не подтверждено/);assert.doesNotMatch(report().innerHTML,/✓/);
  closeModal();delete openXrayVersions.pending;storage.clear();
}
for(const bad of [d=>({...d,done:false}),d=>({...d,done:undefined}),d=>({...d,version:'1.0.1'}),d=>({...d,ok:false}),
  d=>({...d,steps:[]}),d=>({...d,steps:d.steps.slice(0,2)}),d=>({...d,steps:[d.steps[0],d.steps[1],d.steps[1]]})]){
  let j;
  reply=(path,body)=>{
    if(body){j=body;return new Response('SECRET',{status:202,headers:{'Content-Type':'text/html'}})}
    if(path===url)return json({},404);
    return json(bad(job(j,'applied','updated')));
  };
  const count=posts.length;
  await start();assert.equal(posts.length,count+1);assert.equal(reads.at(-1).path,url+'?job_id='+j.job_id);
  assert.match(report().innerHTML,/не подтверждено/);assert.doesNotMatch(report().innerHTML,/✓|SECRET/);
  closeModal();delete openXrayVersions.pending;storage.clear();
}
`)
}

func TestXrayFleetUIForeignDialog(t *testing.T) {
	runXrayFleetUI(t, `
let finish,started;
const inFlight=new Promise(resolve=>started=resolve);
reply=(path,body)=>{
  if(body){started();return new Promise(resolve=>finish=()=>resolve(json(job(body),202)))}
  return json({},404);
};
const launch=start();await inFlight;await choose('1.0.2');assert.equal(posts.length,1);
modal('<div id="foreign"></div>');ids.foreign.textContent='keep';
finish();await launch;assert.equal(ids.foreign.textContent,'keep');assert.deepEqual(notices,[]);
assert.equal(reads.length,1);
delete openXrayVersions.pending;
const sent=posts[0].body;
reply=()=>json(job(sent,'error','changed'));
await openXrayVersions();assert.equal(reads.at(-1).path,url+'?job_id='+sent.job_id);
assert.match(report().innerHTML,/изменились/);assert.equal(posts.length,1);
`)
}

func TestXrayFleetUISecondEntry(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+"\n"+uiFunctionBetween(t, "async function loadVersions(", "async function restartService(")+`
const assert=require('node:assert/strict'),BASE='',locale='en',el={};let opened=0;
const document={getElementById:()=>el},openXrayVersions=()=>opened++,askPanel=()=>false;
let fetch=async()=>({json:async()=>({components:[{name:'xray',current:'<img>',latest:"1' onclick='oops",update_available:true}]})});
(async()=>{
  await loadVersions();assert.doesNotMatch(el.innerHTML,/<img>|' onclick='oops/);
  await updateComponent('xray','1.2.3');assert.equal(opened,1,'Xray quick update bypasses the picker');
  let reject;
  fetch=()=>new Promise((_,fail)=>reject=fail);
  const slow=loadVersions();
  fetch=async()=>({json:async()=>({components:[{name:'xray',current:'1.2.4'}]})});
  await loadVersions();reject(new DOMException('Superseded read','AbortError'));await slow;
  assert.match(el.innerHTML,/1\.2\.4/);
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestXrayFleetUIPartial(t *testing.T) {
	runXrayFleetUI(t, `
 let sent;
 reply=(path,body)=>{
   if(body){sent=body;return json(job(body),202)}
   if(path===url)return json({},404);
   const d=job(sent,'error','rolled_back');d.steps[0].state='updated';return json(d);
 };
 await start();
 assert.equal(ids['xray-current'].textContent,'1.0.2','master changed although node rollback stopped the update');
 assert.equal(side.textContent,'1.0.2');
 assert.doesNotMatch(report().innerHTML,/✓/);
 versions.fleet={...fleet,revision:'rev:2'};
 await choose('1.0.1');assert.equal(posts.length,2);assert.equal(posts[1].body.revision,'rev:2');
 `)
}

func TestXrayFleetUILiveRecheck(t *testing.T) {
	runXrayFleetUI(t, `
reply=(path,body)=>body?json(job(body),202):json({},404);
await start();
const partial=job(posts[0].body,'error','failed');partial.steps[0].state='updated';
reply=()=>json(partial);await ids['xray-recheck'].onclick();
assert.equal(ids['xray-current'].textContent,partial.version);
assert.equal(side.textContent,partial.version);assert.equal(posts.length,1);
`)
}

func TestXrayFleetUIResumeRecheck(t *testing.T) {
	runXrayFleetUI(t, `
const running={job_id:'a'.repeat(32),version:'1.0.2'},exact=url+'?job_id='+running.job_id;
reply=path=>{if(path===url)return json(job(running));throw Error('offline')};
await openXrayVersions();
const done=job(running,'applied','updated');done.steps[0].state='updated';
reply=()=>json(done);await ids['xray-recheck'].onclick();
assert.deepEqual(reads.map(r=>r.path),[url,exact,exact]);assert.equal(posts.length,0);
assert.doesNotMatch(report().innerHTML,/Последнее обновление/);
assert.equal(ids['xray-current'].textContent,running.version);
assert.equal(side.textContent,running.version);
`)
}

func TestXrayFleetUISavedHistory(t *testing.T) {
	runXrayFleetUI(t, `
const saved={job_id:'a'.repeat(32),version:'1.0.2'},exact=url+'?job_id='+saved.job_id;
versions.current=side.textContent='1.0.4';
for(const recheck of [false,true]){
  storage.set('xray-fleet:'+BASE,JSON.stringify(saved));
  const old=job(saved,'error','rolled_back');old.steps[0].state='updated';
  reply=()=>recheck?json({},404):json(old);
  await openXrayVersions();
  if(recheck){reply=()=>json(old);await ids['xray-recheck'].onclick()}
  assert.equal(reads.at(-1).path,exact);
  assert.equal(ids['xray-current'].textContent,versions.current);
  assert.equal(side.textContent,versions.current);
  assert.match(report().innerHTML,/Последнее обновление.*1\.0\.2/);
  assert(!storage.size && !openXrayVersions.pending);closeModal();
}
storage.set('xray-fleet:'+BASE,JSON.stringify(saved));
let first=true;
reply=()=>{if(first){first=false;return json(job(saved))}return json(job(saved,'applied','updated'))};
await openXrayVersions();assert.equal(ids['xray-current'].textContent,saved.version);
assert.equal(side.textContent,saved.version);assert.equal(posts.length,0);
`)
}

func TestXrayFleetUIEmptyHistoryRecheck(t *testing.T) {
	runXrayFleetUI(t, `
reply=()=>{throw Error('offline')};
await openXrayVersions();assert.match(report().innerHTML,/Проверить статус/);
reply=()=>json({},404);await ids['xray-recheck'].onclick();
assert.equal(report().textContent,'');assert(!fields().disabled);
assert.deepEqual(reads.map(r=>r.path),[url,url]);assert.equal(posts.length,0);
`)
}

func TestXrayFleetUIReadOnlyHistory(t *testing.T) {
	runXrayFleetUI(t, `
const j={job_id:'a'.repeat(32),version:'1.0.2'};
reply=()=>json(job(j,'applied','updated'));
await openXrayVersions();assert.match(report().innerHTML,/Последнее обновление/);
assert.match(fields().innerHTML,/1\.0\.0/);assert(!check().checked);
reply=()=>json(job(j,'error','waiting'));
await openXrayVersions();assert.match(report().innerHTML,/не запускалось/);assert.doesNotMatch(report().innerHTML,/✓/);
versions.stable='broken';await openXrayVersions();assert.match(fields().textContent,/Не удалось/);
assert.equal(posts.length,0);
`)
}

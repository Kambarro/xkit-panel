package main

import "testing"

func TestRentNodeSettingsIndependent(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+nodeSettingsJS(t)+`
let expertMode=false;const posts=[];
const askPanel=async()=>true;
async function fetch(url,opts){
 const body=JSON.parse(opts.body);posts.push([url,opts.method,body]);
 const key=Object.keys(body).find(k=>k!=='id');
 return Response.json({ok:true,node:{ID:'n',[key[0].toUpperCase()+key.slice(1)]:body[key]}});
}
(async()=>{
 startCard();
 for(const k of ['name','note','priority','price','capacity','country'])await get(k).blur();
 edit('priority','4');await get('priority').blur();assert.equal(posts.length,0);
 for(const [key,value,want] of [['name','Draft','Draft'],['note','Keep\nline','Keep\nline'],['country','nl','NL'],['priority','0',0],['price','3.5',3.5],['capacity','8',8]]){
  if(key==='priority')expertMode=true;
  const count=posts.length;edit(key,value);await tick();assert.equal(posts.length,count);
  await enterField(key);
  if(key==='note'){assert.equal(posts.length,count);await get(key).blur()}
  await tick();assert.equal(posts.length,count+1,key+' must save independently');
  assert.deepEqual(posts.at(-1),[BASE+'/api/nodes/settings','POST',{id:'n',[key]:want}]);
  assert.equal(state(key),'saved');assert.match(get(key+'-status').textContent,/✓/);
  await get(key).blur();await tick();assert.equal(posts.length,count+1);
 }
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentSettingsKeepUnconfirmed(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+nodeSettingsJS(t)+`
let closed=false,notice=false,expertMode=false,code=409,hold,posts=[];
const closeModal=()=>closed=true,show=()=>{},toast=()=>notice=true;
const initial={ok:true,target:'node',id:'n',today:'2028-03-01',expiry:0,date:'',days:0};
async function fetch(url,opts){
 if(url.endsWith('/nodes/settings')){posts.push(JSON.parse(opts.body));await hold;return Response.json({ok:true,node:{ID:'n',Note:'draft'}})}
 if(opts.body)return {status:code};
 return {status:200,json:async()=>initial};
}
(async()=>{
 for(code of [409,502]){
  modal(rentEditor());await bindRent('node','n');startCard();type('+30');edit('note','draft');
  let release;hold=new Promise(r=>release=r);posts=[];
  const settings=get('note').blur();await tick();assert.deepEqual(posts,[{id:'n',note:'draft'}]);
  await fields.days.onblur();release();await settings;await tick();
  assert.equal(state('note'),'saved');assert.equal(closed,false);assert.equal(notice,false);
  assert.equal(fields.days.value,'+30');assert.equal(fields.status.dataset.state,'error');assert.equal(fields.reload.hidden,false);
 }
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentMidnightPreview(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
const expertMode=false,toast=()=>{};let calls=0;
async function fetch(){calls++;return {ok:false,text:async()=>''}}
const submit=()=>addNode({preventDefault(){},target:form()});
(async()=>{
 Date.now=()=>Date.parse('2028-02-28T23:59:59Z');openAddNode();type('1');assert.equal(fields.date.value,'2028-02-29');
 Date.now=()=>Date.parse('2028-02-29T00:00:01Z');await submit();assert.equal(calls,0);assert.equal(fields.date.value,'2028-03-01');assert.equal(fields.status.dataset.state,'error');
 await submit();assert.equal(calls,1);
 Date.now=()=>Date.parse('2028-03-01T00:00:00Z');type('+1');assert.equal(fields.date.value,'2028-03-02');
 Date.now=()=>Date.parse('2028-03-02T00:00:00Z');await pick('2028-03-04');assert.equal(fields.days.value,'2');await submit();assert.equal(calls,2);
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentExistingMidnightReview(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
let now='2028-02-28T23:59:59Z'; Date.now=()=>Date.parse(now);
const receipt={ok:true,target:'master',id:'',today:'2028-02-28',expiry:0,date:'',days:0};
const calls=[];
async function fetch(url,opts){calls.push(opts.method||'GET');return {status:200,json:async()=>receipt}}
(async()=>{
 modal(rentEditor());await bindRent('master');type('+1');assert.equal(fields.date.value,'2028-02-29');
 now='2028-02-29T00:00:01Z';await enter();await fields.days.onblur();
 assert.deepEqual(calls,['GET']);assert.equal(fields.date.value,'2028-03-01');assert.equal(fields.status.dataset.state,'error');
 Object.assign(receipt,{today:'2028-02-29',date:'2028-03-01',days:1,expiry:Date.parse(now)/1000+86400});
 await enter();await fields.days.onblur();assert.deepEqual(calls,['GET','POST']);assert.equal(fields.status.dataset.state,'saved');
 now='2028-03-01T00:00:00Z';type('2');assert.equal(fields.date.value,'2028-03-03');
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentReceiptAcrossMidnight(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
let now='2028-02-28T23:59:59Z'; Date.now=()=>Date.parse(now);
const calls=[],receipt={ok:true,target:'node',id:'n',today:'2028-02-28',date:'2028-02-29',days:1,expiry:Date.parse('2028-02-29T23:59:59Z')/1000};
let reply=receipt;
async function fetch(url,opts){calls.push(opts.body?JSON.parse(opts.body).value:'GET');return Response.json(reply)}
(async()=>{
 modal(rentEditor());const loading=bindRent('node','n');now='2028-02-29T00:00:01Z';await loading;
 assert.equal(fields.days.value,'0');type('1');assert.equal(fields.date.value,'2028-03-01');
 now='2028-02-29T23:59:59Z';reply={...receipt,today:'2028-02-29',date:'2028-03-01',expiry:Date.parse(now)/1000+86400};
 const saving=enter();type('2');await fields.days.onblur();now='2028-03-01T00:00:01Z';await saving;
 await fields.days.onblur();assert.deepEqual(calls,['GET','1']);assert.equal(fields.date.value,'2028-03-03');
 assert.equal(fields.status.dataset.state,'error');
 reply={...receipt,today:'2028-03-01',date:'2028-03-03',days:2,expiry:Date.parse(now)/1000+172800};
 await enter();assert.deepEqual(calls,['GET','1','2']);assert.equal(fields.status.dataset.state,'saved');
 now='2028-03-01T23:59:59Z';reply={...reply,today:'2028-03-02',days:1};
 const loadingNew=fields.reload.onclick();now='2028-03-02T00:00:01Z';await loadingNew;
 assert.equal(fields.days.value,'1');type('1');assert.equal(fields.date.value,'2028-03-03');
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func rentFormJS(t *testing.T) string {
	t.Helper()
	return uiEscapingFunction(t) + uiFunctionBetween(t, "function pathModeOptions(", "function nodePathControl(") + uiFunctionBetween(t, "function hint(", "function genPassword(") + `
const assert=require('node:assert/strict'),BASE='/p',tr=(ru,en)=>locale==='en'?en:ru;
let locale='ru',html,root,fields;
const setTimeout=()=>{},normalizeCountry=x=>x,window={};
const document={querySelector:s=>root,querySelectorAll:()=>[],getElementById:()=>null};
function modal(markup){
 if(root)root.isConnected=false;
 html=markup;fields={};
 for(const m of html.matchAll(/\bdata-rent-(\w+)\b/g))fields[m[1]]={value:'',dataset:{},setAttribute(k,v){this[k]=String(v)}};
 root={isConnected:true,querySelector:s=>fields[s.match(/data-rent-(\w+)/)[1]]};
}
class FormData{constructor(target){return target}}
function form(){
 const controls={'[data-rent]':root,'[type=submit]':{},'fieldset':{},'[data-add-status]':{},'[data-check-nodes]':{hidden:true},'#add-rent':{}};
 return Object.assign(new Map([['country','DE'],['host','192.0.2.1:2222'],['ssh_pass','test']]),{isConnected:true,querySelector:s=>controls[s]});
}
function type(value){fields.days.value=value;fields.days.oninput()}
function pick(value){fields.date.value=value;fields.date.oninput();return fields.date.onchange()}
const enter=()=>fields.days.onkeydown({key:'Enter',preventDefault(){}});
`
}

func TestRentDraftOnAdd(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
process.env.TZ='Europe/Moscow'; Date.now=()=>Date.parse('2028-02-28T23:59:59Z');
const expertMode=false,requests=[],toast=()=>{};
async function fetch(url,opts){requests.push([url,JSON.parse(opts.body)]);return {ok:false,text:async()=>''}}
async function submit(want){
 const count=requests.length;
 await addNode({preventDefault(){},target:form()});
 if(!want){assert.equal(requests.length,count);return}
 assert.equal(requests.length,count+1);const [url,body]=requests.at(-1);
 assert.equal(url,BASE+'/api/nodes/add');assert.deepEqual(Object.fromEntries(Object.entries(body).filter(([k])=>k.startsWith('expiry'))),want);
}
(async()=>{
 openAddNode();assert.match(html,/Срок аренды/);assert.doesNotMatch(html,/переключит клиентов/);
 assert.equal(fields.forever['aria-pressed'],'true');await submit({});
 type('+1');await enter();await fields.days.onblur();assert.equal(fields.date.value,'2028-02-29');assert.equal(requests.length,1);
 await submit({expiry_days:1});
 await pick('2028-03-01');assert.equal(fields.days.value,'2');await submit({expiry_date:'2028-03-01'});
 await pick('2028-02-28');assert.equal(fields.days.value,'0');await submit({expiry_date:'2028-02-28'});
 await pick('1969-12-30');await submit(null);
 for(const value of ['','0','-1','1.2','+','3651','+3651','1e2']){type(value);await submit(null);assert.equal(fields.status.dataset.state,'error')}
 type('3650');await submit({expiry_days:3650});
 await fields.forever.onclick();assert.equal(fields.days.value,'');assert.equal(fields.date.value,'');await submit({});
 locale='en';openAddNode();assert.match(html,/Rental/);assert.match(html,/\+30/);assert.match(html,/UTC/);
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentExistingEditor(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
const id='node&1',target='node',today='2028-02-28',base=Date.parse(today)/1000;
const receipt=(days,extra={})=>({ok:true,id,target,today,expiry:days===null?0:base+(days+1)*86400-1,
 date:days===null?'':new Date((base+days*86400)*1000).toISOString().slice(0,10),days:days??0,...extra});
const calls=[];let reply;
async function fetch(url,opts){
 calls.push([url,opts.body&&JSON.parse(opts.body)]);
 assert.ok(opts.signal instanceof AbortSignal);assert.equal(opts.redirect,'error');
 assert.equal(opts.method||'GET',opts.body?'POST':'GET');
 return {status:200,json:async()=>reply};
}
function start(data){reply=data;modal(rentEditor());return bindRent(data.target,data.id)}
(async()=>{
 await start(receipt(2));assert.deepEqual(calls,[[BASE+'/api/rental?target=node&id=node%261',undefined]]);
 assert.equal(fields.date.value,'2028-03-01');assert.equal(fields.days.value,'2');assert.notEqual(fields.status.dataset.state,'saved');
 type('+30');assert.equal(fields.date.value,'2028-03-31');assert.equal(calls.length,1);
 let release;reply=new Promise(r=>release=r);const saving=enter();fields.days.onblur();
 assert.notEqual(fields.status.dataset.state,'saved');assert.deepEqual(calls.slice(1),[[BASE+'/api/rental',{target,id,value:'+30',expected:receipt(2).expiry}]]);
 release(receipt(32));await saving;await fields.days.onblur();assert.equal(calls.length,2);
 assert.equal(fields.status.dataset.state,'saved');assert.match(fields.status.textContent,/✓/);assert.equal(fields.days.value,'32');
 reply=receipt(0);await pick(today);assert.equal(calls[2][1].value,today);assert.equal(fields.days.value,'0');
 for(const v of ['','0','-1','3651']){type(v);await fields.days.onblur();assert.equal(fields.status.dataset.state,'error')}
 assert.equal(calls.length,3);reply=receipt(null);await fields.forever.onclick();assert.equal(calls[3][1].value,'forever');
 assert.equal(fields.forever['aria-pressed'],'true');assert.equal(fields.date.value,'');
 type('30');reply=receipt(30);await fields.days.onblur();assert.deepEqual(calls[4][1],{target,id,value:'30',expected:0});
 const master={target:'master',id:''};await start(receipt(-3,master));assert.equal(calls[5][0],BASE+'/api/rental?target=master');
 assert.equal(fields.days.value,'-3');reply=receipt(30,master);await fields.plus.onclick();
 assert.deepEqual(calls[6][1],{...master,expected:receipt(-3).expiry,value:'+30'});assert.equal(fields.days.value,'30');
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentDashboardAndNodeUTC(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+uiFunctionBetween(t, "function renderRentals(", "Object.assign(I18N.en,")+uiFunctionBetween(t, "async function loadDash(){", "function assignedNodeLink(")+uiFunctionBetween(t, "function validNodeList(", "function nodeNav(")+uiFunctionBetween(t, "async function openNodeHub(", "let passportPollTimer")+`
process.env.TZ='Europe/Moscow';
const expiry=Date.parse('2028-03-01T23:59:59Z')/1000,n={id:'n',name:'<test>',expiry,priority:0,enabled:true,health:'alive'};
const list={replaceChildren(){this.rows=[]},append(el){this.rows.push(el)}},texts={},setText=(k,v)=>texts[k]=v;
const label={dataset:{rentNode:'n'}},note={value:'draft'},screenVisit=0,expertMode=false,sshMigrations=new Set();
const nodeStatusBadge=()=>'',flag=()=>'',nodeTunnelLabel=()=>'',nodePathControl=()=>'',actionTile=()=>'',applyExpert=()=>{},nodeSettingsButton=()=>'<button onclick="openNodeHub()">';
document.getElementById=id=>({'rental-list':list,'ns-note':note}[id]);
document.querySelectorAll=()=>[label];
document.createElement=tag=>({style:{},dataset:{},children:[],append(...args){this.children.push(...args)}});
const doctorRepairs=new Set(['pending']),dashVisible=()=>false,refreshResources=()=>{},setDashPeriod=()=>{},startDashLive=()=>{},dashPeriod='',updateDashKPI=()=>{},renderDashEvents=()=>{},renderDashNodes=()=>{};
let calls=[],nodes=[n],lateDash;
async function fetch(url,opts){
 if(url===BASE+'/api/dashboard')return {status:200,json:async()=>new Promise(r=>lateDash=r)};
 if(url===BASE+'/api/nodes')return {ok:true,json:async()=>nodes};
 calls.push(url);
 const master=url.endsWith('=master');
 const d={ok:true,target:master?'master':'node',id:master?'':'n',today:'2028-02-28',expiry,date:'2028-03-01',days:2};
 if(master)Object.assign(d,{expiry:0,date:'',days:0});
 if(opts.body)Object.assign(d,{expiry:expiry+86400,date:'2028-03-02',days:3});
 return {status:200,json:async()=>d};
}
(async()=>{
 renderRentals([n],0);assert.equal(texts['rental-next'],'01.03.2028');
 assert.match(nodeRentLabel(n),/01\.03\.2028/);
 await list.rows[1].onclick();assert.equal(calls.at(-1),BASE+'/api/rental?target=master');assert.match(html,/Мастер/);
 await list.rows[0].onclick();assert.equal(calls.at(-1),BASE+'/api/rental?target=node&id=n');
 assert.match(html,/openNodeHub/);assert.doesNotMatch(html,/<test>/);assert.equal(fields.date.value,'2028-03-01');
 await openNodeHub('n',n.name);assert.match(html,/data-rent-days/);assert.match(html,/id="ns-priority"[^>]+value="0"/);
 const oldDash=loadDash();
 const before=root;type('3');await enter();lateDash({nodes:[{...n,expiry}],master_expiry:0});await oldDash;assert.equal(root,before);assert.equal(note.value,'draft');
 assert.equal(texts['rental-next'],'02.03.2028');assert.match(label.textContent,/02\.03\.2028/);
 let release;nodes=new Promise(r=>release=r);const slow=openNodeHub('n','old');await new Promise(r=>setImmediate(r));
 await openRent(null);const current=root;release([n]);await slow;
 assert.equal(root,current,'late node request must not replace the master editor');
 nodes=[];await openNodeHub('missing','old');assert.equal(root,current,'unknown node cannot be edited');
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentUncertainAndStale(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+`
const initial={ok:true,target:'node',id:'a',today:'2028-03-01',expiry:0,date:'',days:0};
const added={...initial,expiry:Date.parse('2028-03-31T12:00Z')/1000,date:'2028-03-31',days:30};
const requests=[];let response;
async function fetch(url,opts){requests.push(opts.body?JSON.parse(opts.body):url);return response}
const ok=d=>({status:200,json:async()=>d});
async function start(d){modal(rentEditor());response=ok(d);return bindRent('node',d.id)}
(async()=>{
 for(const failure of [{status:409},{status:500},{status:200,json:async()=>{throw Error('body timeout')}},
   ok({...added,id:'b'}),ok({...added,target:'master'}),ok({...added,ok:false}),ok(initial)]){
   await start(initial);response=failure;type('+30');await enter();
   assert.equal(fields.status.dataset.state,'error');assert.equal(fields.days.value,'+30');assert.equal(fields.reload.hidden,false);
   if(failure.status===409)assert.match(fields.status.textContent,/Конфликт/);
   const count=requests.length;await fields.days.onblur();await enter();assert.equal(requests.length,count);
   response=ok(added);await fields.reload.onclick();await fields.days.onblur();assert.equal(requests.length,count+1);
   assert.equal(requests.at(-1),BASE+'/api/rental?target=node&id=a');assert.equal(fields.days.value,'30');
 }
 await start(initial);response=ok(added);await pick(added.date);assert.equal(fields.status.dataset.state,'error','no confirmation for noon instead of the end of day');
 await start(initial);let release;
 response=ok(new Promise(r=>release=r));type('+30');const late=enter();
 await start({...initial,id:'b'});type('7');release(added);await late;
 assert.equal(fields.days.value,'7');assert.notEqual(fields.status.dataset.state,'saved');
 await start(initial);response=ok(new Promise(r=>release=r));type('30');const pending=enter();
 type('+1');release(added);await pending;
 assert.equal(fields.days.value,'+1');assert.notEqual(fields.status.dataset.state,'saved');
 assert.equal(fields.date.value,'2028-04-01','new preview must use the acknowledged base');
 response=ok({...added,days:31,date:'2028-04-01',expiry:added.expiry+86400});await fields.days.onblur();
 assert.equal(requests.at(-1).expected,added.expiry);assert.equal(fields.days.value,'31');
 await start(initial);response=ok(new Promise(r=>release=r));type('+30');const first=enter();
 const count=requests.length;type('1');await fields.days.onblur();assert.equal(requests.length,count);
 response=ok({...initial,days:1,date:'2028-03-02',expiry:Date.parse('2028-03-02T00:00Z')/1000});release(added);await first;
 assert.deepEqual(requests.at(-1),{target:'node',id:'a',value:'1',expected:added.expiry});assert.equal(fields.days.value,'1');
 await start(initial);await fields.plus.onclick({detail:2});assert.equal(requests.at(-1),BASE+'/api/rental?target=node&id=a');
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestRentWaitForSaveOnClose(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+uiFunctionBetween(t, "function closeModal(){", "function toast(")+`
const initial={ok:true,target:'master',id:'',today:'2028-03-01',expiry:0,date:'',days:0};
let reply=initial,closed=false;
const dialog={querySelector:s=>s==='[data-rent]'?root:null,close(){closed=true},remove(){}};
document.getElementById=k=>k==='modal'?dialog:null;
async function fetch(){return {status:200,json:async()=>reply}}
(async()=>{
 modal(rentEditor());await bindRent('master');type('+30');
 let release;reply=new Promise(r=>release=r);const pending=enter();closeModal();assert.equal(closed,false);
 release({ok:false});await pending;assert.equal(closed,false);assert.equal(fields.days.value,'+30');
 reply=initial;await fields.reload.onclick();type('1');reply=new Promise(r=>release=r);
 const saved=enter();closeModal();assert.equal(closed,false);
 release({...initial,days:1,date:'2028-03-02',expiry:Date.parse('2028-03-02T00:00Z')/1000});await saved;assert.equal(closed,true);
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

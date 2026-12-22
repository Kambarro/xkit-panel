package main

import "testing"

func runClientCreateUI(t *testing.T, test string) {
	t.Helper()
	js := uiFunctionBetween(t, "async function clientFormHTML(", "async function showCryptoLink(")
	runUIJavaScript(t, uiEscapingFunction(t)+`(async()=>{`+js+`
const assert=require('node:assert/strict'),BASE='/panel',hint=()=>'',flag=hint,displayEmail=s=>s.split('@')[0];
let locale='ru',expertMode=false,html='',errors=[],requests=[];
const tr=(ru,en)=>locale==='en'?en:ru,modal=s=>html=s,toast=(s,ok=true)=>errors.push({s,ok});
const fetch=async (url,opts={})=>{requests.push([url,opts]);return respond(url,opts)};
`+uiFunctionBetween(t, "function fetchWithTimeout(", "function renderDoctorStrip(")+`
let respond=()=>Response.json([{country:'NL'},{country:'<bad>'}]);
`+test+`})().catch(err=>{console.error(err);process.exitCode=1});`)
}

func TestClientCreateFormModes(t *testing.T) {
	runClientCreateUI(t, `
const f=new Map(Object.entries({name:'alex',country:'NL',hwid:'4',days:'45',gb:'100',note:' text '}));
for(const expert of [false,true,false]){
  expertMode=expert;locale=expert?'en':'ru';requests=[];
  await openCreateClient();
  const fields=[...html.matchAll(/name="(\w+)"/g)].map(m=>m[1]);
  assert.deepEqual(fields,expert?['name','country','hwid','days','gb','note']:['name']);
  assert.deepEqual(requests.map(r=>r[0]),expert?['/panel/api/countries']:[]);
  const base={name:'alex',email:'alex',country:'any',hwid_limit:0,expiry_days:0,quota_gb:0};
  assert.deepEqual(clientFormBody(f),expert?{...base,country:'NL',hwid_limit:4,expiry_days:45,quota_gb:100,note:'text'}:base);
  if(expert){
    assert.match(html,/name="country"[^>]*><option value="any"/);
    for(const [key,n] of [['hwid',2],['days',30],['gb',0]])assert.ok(html.includes('name="'+key+'" value="'+n+'"'));
    assert.ok(html.includes('Devices')&&html.includes('wizPick(')&&html.includes('wizCustom('));
    assert.ok(html.includes('value="NL"')&&!html.includes('<bad>'));
    respond=()=>Response.json([]);
    await openCreateClient();
    assert.ok(html.includes('Solo mode'));
    f.delete('country');assert.equal(clientFormBody(f).country,'any');
  }else assert.ok(html.includes('Имя')&&!html.includes('wizPick('));
}`)
}

const clientSubFixture = `
const email='alex+one@xkit.local',sub_id='demo',url='https://test.invalid/s/demo',png='data:image/png;base64,';
const data={email,sub_id,uuid:'u',subscription_url:url,subscription_qr:png+'AAAA',links:['demo:<test>&foo','demo:two'],link_qrs:[png+'BBBB',png+'CCCC']};
const navigator={},copy=[{},{},{}],document={querySelectorAll:()=>copy,getElementById:()=>null};
respond=()=>Response.json(data);`

func TestClientCreateSubscription(t *testing.T) {
	runClientCreateUI(t, clientSubFixture+`
locale='en';
await openSub(email);
assert.deepEqual(requests.map(r=>r[0]),['/panel/api/subscription?email=alex%2Bone%40xkit.local&qr=1']);
assert.deepEqual([...html.matchAll(/<img [^>]*src="([^"]+)"/g)].map(m=>m[1]),[data.subscription_qr,...data.link_qrs]);
assert.ok(html.includes('Copy subscription link')&&html.includes(url)&&html.includes('showCryptoLink(')&&html.includes('copyCryptoLink('));
assert.ok(html.includes('demo:&lt;test&gt;&amp;foo')&&!html.includes('<test>')&&!html.includes('/api/qr'));
const written=[];navigator.clipboard={writeText:s=>written.push(s)};
for(const btn of copy)await btn.onclick();
assert.deepEqual(written,[url,...data.links]);
navigator.clipboard.writeText=()=>Promise.reject(Error());
await copy[0].onclick();assert.equal(errors.at(-1).ok,false);
locale='ru';data.link_qrs[0]='';
await openSub(email);
assert.deepEqual([...html.matchAll(/<img [^>]*src="([^"]+)"/g)].map(m=>m[1]),[data.subscription_qr,png+'CCCC']);
assert.ok(html.includes('demo:&lt;test&gt;')&&html.includes('demo:two'));
assert.equal(html.match(/data-copy-sub/g).length,3);
data.link_qrs=undefined;
await openSub(email);
assert.ok(html.includes('Скопировать ссылку подписки')&&html.includes('demo:two')&&!html.includes('/api/qr'));
html='';data.links=null;
await openSub(email);
assert.ok(html.includes(url)&&html.includes('Нет доступных подключений'));
html='create form';document.getElementById=()=>({});
await openSub(email);assert.equal(html,'create form');
`)
}

const clientSubmitFixture = clientSubFixture + `
const created={client:{Email:email,SubID:sub_id},sub_id,uuid:'u'};
const values=new Map([['name','alex+one'],['hwid','3'],['days','90'],['gb','50'],['country','NL']]);
const FormData=class{constructor(){return values}};
let refresh=0;
const loadScreen=()=>{refresh++},closeModal=()=>html='';
function formEvent(){
  const submit={},fields={},status={};
  const target={dataset:{full:String(expertMode)},isConnected:true,querySelector:s=>s.includes('submit')?submit:s==='fieldset'?fields:status};
  return {preventDefault(){},target,submit,fields,status};
}
const posts=()=>requests.filter(([,o])=>o.method==='POST').length;
`

func TestClientCreateAndOpenOnce(t *testing.T) {
	runClientCreateUI(t, clientSubmitFixture+`
for(const expert of [false,true]){
  expertMode=expert;requests=[];refresh=0;html='';
  const event=formEvent();
  respond=(_,o)=>Response.json(o.method==='POST'?created:data);
  await Promise.all([createClient(event),createClient(event)]);
  assert.equal(posts(),1);assert.equal(refresh,1);
  assert.deepEqual(requests.map(r=>r[0]),['/panel/api/clients/create','/panel/api/subscription?email=alex%2Bone%40xkit.local&qr=1']);
  assert.deepEqual(JSON.parse(requests[0][1].body),{name:'alex+one',email:'alex+one',country:expert?'NL':'any',hwid_limit:expert?3:0,expiry_days:expert?90:0,quota_gb:expert?50:0});
  assert.ok(html.includes(url)&&html.includes(data.subscription_qr));
}`)
}

func TestClientCreateChecksReceiptAndPreview(t *testing.T) {
	runClientCreateUI(t, clientSubmitFixture+`
for(const receipt of [{client:{Email:email}}, {...created,client:{Email:email,SubID:'other'}}, {...created,client:{Email:'other@xkit.local'}}, {...created,client:{}}, {...created,error:'err'}, {...created,ok:false}, {...created,client:{Email:email}}]){
  requests=[];errors=[];html='form';
  respond=(_,o)=>Response.json(o.method==='POST'?receipt:data);
  await createClient(formEvent());
  assert.equal(requests.length,1);assert.equal(html,'form');assert.ok(!errors.some(x=>x.ok));
}
for(const change of [{email:'other@xkit.local'},{sub_id:'other'},{uuid:'other'},{subscription_url:url+'x'},
    {subscription_url:'http://test.invalid/s/demo'},{subscription_qr:'https://test.invalid/qr'},{links:[]},{links:['']},{error:'err'},{ok:false}]){
  requests=[];errors=[];html='form';
  respond=(_,o)=>Response.json(o.method==='POST'?created:{...data,...change});
  await createClient(formEvent());
  assert.equal(requests.length,2);assert.equal(html,'form');assert.ok(!errors.some(x=>x.ok));
}
const event=formEvent();
respond=(_,o)=>{if(o.method==='POST')return Response.json(created);event.target.isConnected=false;return Response.json(data)};
html='another modal';await createClient(event);assert.equal(html,'another modal');
`)
}

func TestClientCreateLostResponseAndRetry(t *testing.T) {
	runClientCreateUI(t, clientSubmitFixture+`
const lost=()=>{throw Error('offline')};
for(const failure of [lost,()=>new Response('gateway',{status:502}),()=>new Response('{')]){
  const event=formEvent();requests=[];errors=[];html='form';respond=failure;
  await createClient(event);await createClient(event);
  assert.equal(posts(),1);assert.equal(html,'form');assert.equal(values.get('name'),'alex+one');
  assert.match(event.status.textContent||'',/список/);assert.ok(!errors.some(x=>x.ok));
}
for(const status of [400,409]){
  const event=formEvent();requests=[];errors=[];respond=()=>new Response('rejected',{status});
  await createClient(event);
  assert.equal(posts(),1);assert.equal(html,'form');assert.equal(values.get('name'),'alex+one');
  assert.ok(!event.submit.disabled&&!event.fields.disabled);assert.ok(!errors.some(x=>x.ok));
}
locale='en';
for(const failure of [lost,()=>new Response('gateway',{status:500})]){
  const event=formEvent();requests=[];errors=[];html='form';
  respond=(_,o)=>o.method==='POST'?Response.json(created):failure();
  await createClient(event);
  assert.equal(requests.length,2);assert.equal(html,'form');assert.ok(!errors.some(x=>x.ok));
  assert.ok(event.submit.textContent.includes('subscription')&&!event.submit.disabled);
  respond=()=>Response.json(data);
  await createClient(event);
  assert.equal(posts(),1);assert.equal(requests.length,3);assert.ok(html.includes(url));
}`)
}

func TestClientCreateStalledResponseBody(t *testing.T) {
	runClientCreateUI(t, clientSubmitFixture+`
// Заголовки уже пришли, тело не завершится до отмены запроса.
const AbortSignal={timeout:ms=>globalThis.AbortSignal.timeout(ms===30000?1:ms)};
const guard=setTimeout(()=>assert.fail('Body still pending: '+requests.at(-1)[0]),1000);
const stalled=(signal,status=200)=>new Response(new ReadableStream({
  start(c){signal?.addEventListener('abort',()=>c.error(signal.reason))}
}),{status});
expertMode=true;
respond=(_,o)=>stalled(o.signal);
await openCreateClient();
assert.equal(openCreateClient.pending,false);assert.equal(errors.at(-1).ok,false);
for(const status of [200,400]){
  const event=formEvent();requests=[];
  respond=(_,o)=>stalled(o.signal,status);
  await createClient(event);await createClient(event);
  assert.match(event.status.textContent,/список/);assert.equal(posts(),1);
}
const event=formEvent();requests=[];
respond=(_,o)=>o.method==='POST'?Response.json(created):stalled(o.signal);
await createClient(event);
assert.equal(event.submit.disabled,false);assert.match(event.submit.textContent,/подписку/);
respond=()=>Response.json(data);
await createClient(event);
assert.equal(posts(),1);assert.ok(html.includes(data.subscription_qr));
clearTimeout(guard);
`)
}

func TestClientCreateKeepsOpenForm(t *testing.T) {
	runClientCreateUI(t, `
expertMode=true;
let resolve;
respond=()=>new Promise(done=>{resolve=done});
const first=openCreateClient();
const second=openCreateClient();
assert.equal(requests.length,1);
resolve(Response.json([]));
await Promise.all([first,second]);
assert.ok(html.includes('name="name"'));
respond=()=>new Response('error',{status:500});
await openCreateClient();assert.equal(errors.at(-1).ok,false);
`)
}

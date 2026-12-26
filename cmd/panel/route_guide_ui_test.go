package main

import (
	"strings"
	"testing"
)

func TestRouteGuide(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function ruleEntry(", "function routeDiagramModel(")+`
const assert=require('node:assert/strict'),tr=ru=>ru;
assert.equal(typeof ruleEntry,'function','missing single rule entry');
assert.equal(ruleEntry(' https://Shop.Example.com/offers?q=1#item '),'shop.example.com');
assert.equal(ruleEntry('https://www.youtube.com/@channel'),'www.youtube.com');
assert.equal(ruleEntry('http://Example.com:8080/a/*?tag=@x#*'),'example.com');
assert.equal(ruleEntry('https://[2001:db8::1]/@name'),'2001:db8::1');
assert.equal(ruleEntry('https://192.0.2.7:8080/a/*'),'192.0.2.7');
for(const bad of ['https://010.0.0.1/','http://127.1/*','https://@example.com/'])assert.throws(()=>ruleEntry(bad),bad);
for(const bad of ['https://user@example.com/@channel','https://:pass@example.com/*','https://*.example.com/path','x@example.com'])assert.throws(()=>ruleEntry(bad),bad);
assert.equal(ruleEntry('192.0.2.7'),'192.0.2.7');
assert.equal(ruleEntry('2001:db8::/64'),'2001:db8::/64');
assert.equal(ruleEntry('Example.COM.'),'example.com');
for(const bad of ['', 'a.com b.com','https://user:pass@example.com','example.com/path','*.example.com','http://','a.com:80','file://foo.test'])assert.throws(()=>ruleEntry(bad),bad);
assert.match(routeSummary({mode:'',effective:'solo'}),/Авто.*мастер/i);
assert.match(routeSummary({mode:'antifilter',effective:'solo'}),/Antifilter.*мастер/i);
assert.match(exitSketch('proxy','solo'),/нет|недоступ|не используется/i);
assert.match(exitSketch('direct','ru-direct'),/мастер/i);
assert.match(exitSketch('proxy','ru-direct'),/нода/i);
assert.match(exitSketch('block','ru-direct'),/запрет|заблок|нет выхода/i);
`)
}

func TestRouteOwnerNetworks(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function ruleEntry(", "function routeDiagramModel(")+
		uiFunctionBetween(t, "const routeEl=", "async function readRouting(")+
		uiFunctionBetween(t, "async function saveAlwaysRules(", "async function saveRoute(")+`
const assert=require('node:assert/strict'),tr=ru=>ru,expertMode=true;
const fields={},document={getElementById:id=>fields[id]??={value:'',dataset:{},focus(){}}};
routeData={effective:'ru-direct'};
const input=routeEl('rule-entry'),list=routeEl('always-proxy-domains'),sketch=routeEl('rule-sketch');
Object.assign(routeEl('rule-action'),{value:'proxy',selectedOptions:[{textContent:'Через ноду'}]});
input.value='\nexample.com\n192.0.2.7/24';ruleHint(true);addOwnerEntry();
assert.match(routeEl('rule-preview').textContent,/Строка 3:/);
assert.equal(routeEl('rule-preview').textContent,routeEl('always-msg').textContent);
assert.equal(list.value,'');assert.equal(routeDraft.always,false);
for(const bad of ['999.999.999.999/99','999.999.999.999','a:b','2001:::1','192.0.2.01','192.0.2.1/24',
  '0.0.0.0/0','192.0.2.0/33','192.0.2.0/024','192.0.2.0/24/1','192.0.2.0/24.',
  '::/0','::/129','2001:db8::1/64','2001:db8:0:1::/63','fe80::1%lo','::ffff:192.0.2.1','::ffff:c000:201']){
  input.value=bad;sketch.textContent='old';ruleHint(true);assert.equal(sketch.textContent,'',bad);
  addOwnerEntry();assert.equal(list.value,'',bad);assert.equal(routeDraft.always,false,bad);
  list.value=bad;assert.throws(()=>readOwnerRules(),bad);list.value='';
}
for(const good of ['128.0.0.0/1','192.0.2.128/25','192.0.2.7/32','::1','::/1','2001:db8:0:2::/63',
  '2001:db8::1/128','2001:0db8:0000:0000:0000:0000:0000:0001','::192.0.2.1','пример.рф','123.example']){
  input.value=good;ruleHint();assert.match(sketch.textContent,/нода/,good);
  addOwnerEntry();assert.equal(list.value,good);assert.equal(routeDraft.always,true);list.value='';
}
list.value='good.test\n192.0.2.7/24';
const saveRoute=()=>assert.fail('invalid network sent');
(async()=>{await saveAlwaysRules();assert.equal(routeEl('rule-lists').open,true);assert.match(routeEl('always-msg').className,/text-bad/);})();
`)
}

func TestRouteReceipt(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function ruleEntry(", "function routeDiagramModel(")+`
const assert=require('node:assert/strict'),tr=ru=>ru;
assert.equal(typeof routeMatch,'function','missing positive receipt check');
assert.equal(routeMatch({mode:''},{mode:'solo'}),false);
assert.equal(routeMatch({mode:''},{mode:''}),true);
assert.equal(routeMatch({margin:false},{}),false);
assert.equal(routeMatch({always:{direct_domains:['x.test']}},{always:{}}),false);
assert.equal(routeMatch({always:{block_torrent:true}},{always:{block_torrent:false}}),false);
assert.equal(routeMatch({always:{proxy_domains:['x.test']}},{always:{proxy_domains:['x.test'],direct_domains:null}}),true);
assert.equal(routeMatch({dns:{domestic:'1.1.1.1',remote:['8.8.8.8']}},{dns:{domestic:'1.1.1.1',remote:[]}}),false);
assert.match(routeCause({saved:'blackhole',live:'blackhole',snapshot:true,steps:[{matched:true,source:'budget'}]},tr),/лимит|трафик/i);
assert.doesNotMatch(routeCause({saved:'blackhole',live:'direct',snapshot:true,steps:[{matched:true,source:'budget'}]},tr),/лимит|трафик/i);
`)
}

func TestRouteOwnerEditor(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function ruleEntry(", "function routeDiagramModel(")+`
const assert=require('node:assert/strict'),tr=ru=>ru;
const values={'always-direct-domains':'own.example','always-block-domains':'192.0.2.0/24','always-proxy-domains':'one.test\n2001:db8::1'};
const document={getElementById:id=>({value:values[id],checked:true,dataset:{selected:'["geosite:telegram"]'}})};
assert.equal(typeof readOwnerRules,'function','missing common rule editor');
const policy=readOwnerRules();assert.deepEqual(policy.direct_domains,['own.example']);assert.equal(policy.block_torrent,true);
assert.deepEqual(policy.block_ips,['192.0.2.0/24']);assert.deepEqual(policy.proxy_categories,['geosite:telegram']);
assert.deepEqual(policy.proxy_ips,['2001:db8::1']);assert.deepEqual(policy.proxy_domains,['one.test']);
`)
}

func TestRouteOwnerDraft(t *testing.T) {
	const start = `<details id="rule-lists" oninput="`
	handler := strings.TrimPrefix(uiFunctionBetween(t, start, `"><summary`), start)
	runUIJavaScript(t, uiFunctionBetween(t, "const routeEl=", "function lockRouting(")+
		uiFunctionBetween(t, "function renderAlwaysCats(", "function renderAlwaysConflicts(")+`
const assert=require('node:assert/strict'),tr=ru=>ru,escHtml=s=>s,afCategories=[];
const fields={},document={getElementById:id=>fields[id]??={dataset:{}}};
const onInput=event=>{`+handler+`};
for(const side of ['proxy','direct','block']){
  const id='always-'+side+'-cats',select=routeEl('always-'+side+'-category');
  Object.assign(select,{tagName:'SELECT',value:'geosite:telegram'});
  routeDraft.always=false;routeEl('always-conflicts').textContent='conflict';
  onInput({target:select});assert.equal(routeDraft.always,false,'selection alone');
  assert.equal(routeEl('always-conflicts').textContent,'conflict');
  addAlwaysCategory(side);assert.equal(routeDraft.always,true,'add');
  assert.deepEqual(JSON.parse(routeEl(id).dataset.selected),[select.value]);
  routeDraft.always=false;addAlwaysCategory(side);assert.equal(routeDraft.always,false,'duplicate');
  toggleAlwaysCat(id,select.value);assert.equal(routeDraft.always,true,'remove');
  assert.equal(routeEl(id).dataset.selected,'[]');
}
for(const target of [{tagName:'TEXTAREA'},{tagName:'INPUT',type:'checkbox'}]){
  routeDraft.always=false;onInput({target});assert.equal(routeDraft.always,true,target.tagName);
}
`)
}

func TestRouteAdsReceipt(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function setClientAdsBlock(", "async function deleteClient(")+`
const assert=require('node:assert/strict'),tr=ru=>ru,BASE='',locale='ru';
let writes=0,reads=0,applied=false,drop=false;
const notice={},field={dataset:{adsEmail:'x'},nextElementSibling:notice},document={querySelectorAll:()=>[field]};
const loadScreen=async()=>{},toast=()=>{};
const fetch=async(url,o)=>{if(o.method==='POST'){writes++;if(drop)throw Error('offline')}else reads++;return {ok:true,json:async()=>({ok:true,email:'x',level:2,applied})}};
const mutationReceipt=r=>r.json();
(async()=>{
 await setClientAdsBlock('x',2);assert.match(notice.textContent||'',/не подтвержден/);
 applied=true;await setClientAdsBlock('x',2);assert.match(notice.textContent,/✓/);
 drop=true;await setClientAdsBlock('x',2);assert.doesNotMatch(notice.textContent,/✓/);assert.equal(writes,3);assert.equal(reads,1);
})().catch(e=>{console.error(e);process.exit(1)});
`)
}

func TestRouteListAndVerify(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function ruleEntry(", "function routeDiagramModel(")+`
 const assert=require('node:assert/strict'),tr=ru=>ru;
 assert.equal(typeof routeEntries,'function','missing batch input');
 assert.deepEqual(routeEntries('EXAMPLE.com\n\nhttps://example.com/a\r\n192.0.2.7\n2001:db8::/64'),['example.com','192.0.2.7','2001:db8::/64']);
 assert.throws(()=>routeEntries('ok.example\nbad value'),/2/);
 assert.equal(routeMatch({always:{block_categories:['geosite:telegram']}},{always:{}}),false);
 const document={getElementById:id=>({value:'',checked:false,dataset:{selected:id==='always-block-cats'?'["geosite:telegram"]':'[]'}})};
 assert.deepEqual(readOwnerRules().block_categories,['geosite:telegram']);
 assert.equal(traceExample('example.com'),'example.com');
 assert.equal(traceExample('192.0.2.7/32'),'192.0.2.7');
 assert.equal(traceExample('2001:db8::1/128'),'2001:db8::1');
 for (const token of ['geosite:telegram','geoip:telegram','192.0.2.0/24','2001:db8::/64'])assert.equal(traceExample(token),'');
 `)
}

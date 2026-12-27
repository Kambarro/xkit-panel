package main

import "testing"

func TestNetworkSlowAndSettings(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function panelNetwork(", "const fetch=panelNetwork(")+`
 const assert=require('node:assert/strict');
 const wait=ms=>new Promise(r=>setTimeout(r,ms));
 (async()=>{
 const send=async(url,opt)=>{
   await wait(url.endsWith('/versions')?1800:20);
   return Response.json({value:37});
 };
 const get=panelNetwork('/p',send,()=>{});
 const config=get('/p/api/settings?key=rollback_timeout_sec');await wait(2);
 await Promise.all([config.then(r=>r.json()).then(d=>assert.equal(d.value,37)),get('/p/api/settings',{method:'POST',body:JSON.stringify({key:'theme',value:'dark'})})]);
 const versions=get('/p/api/system/versions');await wait(10);
 assert.equal(await Promise.race([get('/p/api/dashboard').then(()=>'ready'),wait(1300).then(()=>'blocked')]),'ready');
 await versions;
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestNetworkActivityExpiry(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function startClientActivity(", "function providerBudget(")+`
 const assert=require('node:assert/strict');let activityReady=false,clientActivityRun=0,clientActivityRequest=null,expire,count=5,badge='active';
 const clientsVisible=()=>true,updateActivityCount=d=>count=d?.clients_active,paintClientActivity=d=>badge=d.a?.state;
 function setTimeout(fn,ms){assert.ok(ms<=10000);expire=fn;return 1}
 function clearTimeout(){};startClientActivity();expire();assert.equal(count,undefined);assert.equal(badge,undefined);`)
}

func TestNetworkClientsReopen(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function show(id)", "document.querySelectorAll('[data-screen]').forEach(b=>")+
		uiFunctionBetween(t, "let activityReady=", "function providerBudget(")+
		uiFunctionBetween(t, "async function loadScreen(", "window.__provisionWatch=")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',screenOffsets=new Map(),scrollY=0;
 let screenVisit=0,directory=[],hidden=false,count,expire;
 const noop=()=>{},window={scrollTo:noop},paintScene=noop,applyExpert=noop,loadSquads=noop;
 const clients={id:'clients',classList:{contains:()=>hidden,toggle:(_,v)=>hidden=v}};
 const document={querySelector:()=>clients,getElementById:id=>id==='clients'?clients:{value:''},
   querySelectorAll:s=>s==='main section'?[clients]:[]};
 const indexDirectory=d=>directory=d,filterDirectory=noop,setPlacement=noop,readPlacement=async()=>null;
 const trafficHeaderLabel=noop,clientBarClass=noop,escHtml=noop,clientLabel=noop,clientActivityBadge=noop,
   clientCountryButton=noop,trafficCell=noop,clientActions=noop,trafficPeriodTag=noop;
 const updateActivityCount=d=>count=d?.clients_active;
 function setTimeout(fn){expire=fn;return fn}
 function clearTimeout(fn){if(fn===expire)expire=null}
 const list=state=>Response.json([{email:'a',enabled:true,activity:{state}}]);
 const sample=state=>Response.json({clients_active:1,clients:{a:{state}}});
 let getList=()=>list('active'),poll=()=>sample('recent');
 const fetch=url=>url==='/api/clients'?getList():poll();
 (async()=>{
   await loadScreen('clients');assert.equal(directory[0].state,'active');
   let fail;getList=()=>new Promise((_,reject)=>fail=reject);
   count=1;const pending=loadScreen('clients');expire?.();
   assert.equal(directory[0].state,'unknown','hung list kept old activity');assert.equal(count,undefined);
   fail(Error('offline'));await pending;
   await refreshActivity();assert.equal(directory[0].state,'recent');
   let latePoll,lateList;
   poll=()=>new Promise(resolve=>latePoll=resolve);const oldPoll=refreshActivity();
   getList=()=>new Promise(resolve=>lateList=resolve);const oldList=loadScreen('clients');
   show('other');getList=()=>list('active');show('clients');
   // Resolve the new visit first, then deliver both obsolete responses.
   await new Promise(setImmediate);
   assert.equal(directory[0].state,'active');
   lateList(list('recent'));await oldList;assert.equal(directory[0].state,'active');
   latePoll(sample('idle'));await oldPoll;
   assert.equal(directory[0].state,'active');
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestNetworkLive(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function liveTick(", "function startDashLive(")+`
 const assert=require('node:assert/strict');let reads=[],visible=true,ready=true,dashPeriod='5m',lastFull=0,lastLive=0;
 const fetch={canPoll:()=>ready},dashVisible=()=>visible,refreshSidebar=()=>reads.push('sidebar'),refreshDashTraffic=()=>reads.push('recent'),loadDashTraffic=()=>reads.push('history'),refreshKPI=()=>reads.push('kpi'),loadDash=()=>reads.push('full'),refreshActivity=()=>{},pollProvisioningNodes=()=>{},expireNodeSSH=()=>{};
 for(let t=2000;t<=60000;t+=2000)liveTick(t);
 const count=k=>reads.filter(v=>v===k).length;assert.equal(count('sidebar'),30);assert.equal(count('full'),1);assert.equal(count('recent'),15);assert.equal(count('kpi'),14);assert.equal(count('history'),14);
 reads=[];ready=false;liveTick(62000);assert.deepEqual(reads,[]);ready=true;visible=false;liveTick(64000);assert.deepEqual(reads,['sidebar']);`)
}

func TestNetworkQueue(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function panelNetwork(", "const fetch=panelNetwork(")+`
const assert=require('node:assert/strict');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
(async()=>{
 let calls=[],active=0,peak=0,expired=0,mode='ok';
 const send=async(url,opt)=>{
  calls.push(url); active++;peak=Math.max(active,peak);
  try{
   if(mode==='hang')return await new Promise((_,reject)=>opt.signal.addEventListener('abort',()=>reject(opt.signal.reason)));
   if(mode==='html')return new Response('<html>wrong</html>',{headers:{'Content-Type':'text/html'}});
   if(mode==='expired')return new Response('',{status:401});
   await pause(5);const keys=new URL(url,'https://local').searchParams.getAll('read');
   return Response.json(keys.length?{results:keys.map(key=>mode==='large'&&key==='clients'?{status:413,body:null}:{status:200,body:{key}})}:{key:url});
  }finally{active--}
 };
 const get=panelNetwork('/panel',send,()=>expired++,100);
 const api=k=>get('/panel/api/'+k).then(r=>r.json());
 let out=await Promise.all(['dashboard','metrics?network=recent','dashboard','sysstats','system/versions'].map(api));
 assert.equal(calls.length,2);assert.equal(peak,1);assert.deepEqual(out[0],out[2]);assert.equal(out[1].key,'metrics?network=recent');
 const a=new AbortController();let cancelled=get('/panel/api/clients/activity',{signal:a.signal});let kept=api('clients/activity');a.abort();await assert.rejects(cancelled);assert.ok(await kept);
 mode='large';const big=await Promise.all(['clients','sysstats'].map(api));assert.equal(big[0].key,'/panel/api/clients');assert.equal(big[1].key,'sysstats');
 mode='hang';await assert.rejects(api('dashboard'));mode='ok';assert.ok(await api('dashboard'));
 mode='html';await assert.rejects(api('dashboard'));mode='expired';await assert.rejects(api('sysstats'));assert.equal(expired,1);
 mode='ok';global.document={hidden:false};global.navigator={onLine:true};
 const lane=panelNetwork('/panel',send,()=>{},100);
 const start=calls.length;
 await Promise.all(['system/versions','dashboard','sysstats'].map(k=>lane('/panel/api/'+k)));
 assert.match(calls[start],/panel-snapshot/);
 const slow=lane('/panel/api/nodes');await pause(1);const write=lane('/panel/api/nodes/edit',{method:'POST'});
 await assert.rejects(slow);await write;
 let before=calls.length;mode='ok';await get('/panel/api/settings',{method:'POST'});assert.equal(calls.length,before+1);
})().catch(e=>{console.error(e);process.exit(1)});`)
}

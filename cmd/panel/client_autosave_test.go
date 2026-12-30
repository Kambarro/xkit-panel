package main

import "testing"

// Exercise the real card handlers. Keep the network under test control so
// edits between request and acknowledgement are deterministic.
func clientAutosaveJS(t *testing.T, checks string) {
	t.Helper()
	runUIJavaScript(t, uiHintJS(t) + uiEscapingFunction(t)+"\n"+
		uiFunctionBetween(t, "async function mutationReceipt(", "async function doctorReport(")+
		uiFunctionBetween(t, "function modal(html){", "function toast(")+
		uiFunctionBetween(t, "async function openClientSettings(", "async function genClaimLink(")+`
const assert=require('node:assert/strict'),BASE='',locale='en',tr=(ru,en)=>en,displayEmail=s=>s;
const directory=[],filterDirectory=()=>{},notices=[],toast=msg=>notices.push(msg),window={addEventListener(){},removeEventListener(){}};
const boxes=['a','b'].map(tag=>({...element(tag),checked:true}));
const preset={dataset:{quota:'50'}},unlink={dataset:{unlink:'device-a'},isConnected:true,parentElement:{remove(){unlink.removed=true}}};
const fields={},applyExpert=()=>{},document={getElementById:id=>fields[id],querySelectorAll:()=>[],body:{appendChild(el){fields[el.id]=el}},createElement:()=>({
 addEventListener(){},setAttribute(){},firstElementChild:{focus(){}},querySelector:()=>null,
 querySelectorAll:sel=>({'[data-quota]':[preset],'[data-unlink]':[unlink]})[sel]||[],
 showModal(){this.open=true},close(){this.open=false},remove(){delete fields.modal},
 set innerHTML(markup){
  for(const [key,field] of Object.entries(fields))if(key!=='modal'){field.isConnected=false;delete fields[key]}
  for(const [,id,attrs] of markup.matchAll(/id="([^" ]+)"([^>]*)>/g)){
   const value=attrs.match(/value="([^"]*)"/)?.[1]||'';
   fields[id]={...element(value),id,min:attrs.match(/min="([0-9]+)"/)?.[1],max:attrs.match(/max="([0-9]+)"/)?.[1]};
  }
  if(fields['ar-mode'])fields['ar-mode'].value='none';
  if(fields['cl-protos'])fields['cl-protos'].querySelectorAll=()=>boxes;
 }
})};
function element(value=''){return {value,checked:false,style:{},dataset:{},isConnected:true,blur(){this.onblur?.()}}}
const tick=()=>new Promise(r=>setImmediate(r)),posts=[],read={
 '/api/clients':[{email:'alex',expiry:0,quota_bytes:10737418240,used_bytes:500,note:'',hwid_limit:2}],
 '/api/clients/devices':{devices:[{hwid:'device-a'}],count:1,limit:2},'/api/clients/autorenew':{mode:'none',days:30,reset_traffic:false},
 '/api/squads':[], '/api/clients/protocols':{email:'alex',available:[{tag:'a'},{tag:'b'}],effective:['a','b'],squad_id:'',source:'all'},'/api/mtu':{}
};
let approve=false,finishSlow;
const askPanel=async()=>approve;
async function fetch(url,options){
 if(options?.method==='POST')return new Promise(resolve=>posts.push({url,body:JSON.parse(options.body),resolve}));
 if(url.endsWith('/devices?email=slow'))return new Promise(resolve=>{finishSlow=resolve});
 return Response.json(read[url.split('?')[0]]);
}
async function reply(data){posts.at(-1).resolve(data instanceof Response?data:Response.json(data));await tick()}
function edit(el,value){el.value=value;el.oninput()}
(async()=>{
 await openClientSettings('alex');await tick();
 const q=fields['cl-quota'],note=fields['cl-note'],days=fields['cl-days-left'],limit=fields['hwid-lim'];
`+checks+`
})().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestClientAutosaveQuota(t *testing.T) {
	clientAutosaveJS(t, `
 assert.equal(q.value,'10','show the actual quota');
 q.blur();edit(q,'');q.blur();await tick();assert.equal(posts.length,0);
 edit(q,'5');edit(q,'50');await tick();assert.equal(posts.length,0);
 q.onkeydown({key:'Enter',preventDefault(){}});q.blur();await tick();
 assert.equal(posts.length,1);assert.equal(posts[0].url,'/api/clients/renew');
 assert.deepEqual(posts[0].body,{email:'alex',settings_only:true,quota_gb:50});
 const status=fields['cl-quota-status'];assert.notEqual(status.dataset.state,'saved');
 edit(note,'line 1\nline 2');
 await reply({ok:true,email:'alex',expiry:0,quota_bytes:50*1073741824});
 assert.equal(status.dataset.state,'saved');assert.equal(note.value,'line 1\nline 2');
 q.blur();await tick();assert.equal(posts.length,1);
 note.blur();await tick();assert.deepEqual(posts[1].body,{email:'alex',note:note.value});
 await reply({ok:true,note:note.value});
`)
}

func TestClientAutosaveDevicesAndRenewal(t *testing.T) {
	clientAutosaveJS(t, `
 const mode=fields['ar-mode'],reset=fields['ar-reset'],interval=fields['ar-days'];
 for(const field of [days,q,limit,interval,note])field.blur();
 await tick();assert.equal(posts.length,0);
 edit(limit,'4');limit.blur();await tick();assert.deepEqual(posts[0].body,{email:'alex',limit:4});
 edit(limit,'8');limit.blur();await tick();assert.equal(posts.length,1);
 await reply({ok:true,email:'alex',hwid_limit:4});
 assert.notEqual(fields['hwid-lim-status'].dataset.state,'saved');assert.equal(posts[1].body.limit,8);
 await reply({ok:false,error:'blocked'});assert.equal(limit.value,'8');
 assert.match(fields['hwid-lim-status'].textContent,/blocked/);limit.blur();await tick();assert.equal(posts.length,2);
 fields['hwid-lim-retry'].onclick();await tick();assert.deepEqual(posts[2].body,posts[1].body);
 await reply({ok:true,hwid_limit:8});assert.equal(fields['hwid-lim-status'].dataset.state,'saved');
 mode.value='days';mode.onchange();await tick();assert.deepEqual(posts[3].body,{email:'alex',mode:'days',days:30,reset_traffic:false});
 await reply({ok:true,...posts[3].body});reset.checked=true;reset.onchange();await tick();
 assert.deepEqual(posts[4].body,{email:'alex',mode:'days',days:30,reset_traffic:true});await reply({ok:true,...posts[4].body});
 edit(interval,'');interval.blur();await tick();assert.equal(posts.length,5);
 edit(interval,'12');interval.blur();await tick();assert.equal(posts[5].body.days,12);await reply({ok:true,...posts[5].body});
 assert.equal(fields['ar-mode-status'].dataset.state,'saved');
 edit(days,'1');days.blur();await tick();assert.deepEqual(posts[6].body,{email:'alex',settings_only:true,days_left:1});
 await reply(new Response('<html>proxy</html>',{headers:{'Content-Type':'text/html'}}));
 assert.equal(fields['cl-days-left-status'].dataset.state,'error');
`)
}

func TestClientAutosaveRenewalSchedule(t *testing.T) {
	clientAutosaveJS(t, `
 const first=new Date(2028,1,1,12).getTime()/1000,tenth=new Date(2028,1,10,12).getTime()/1000;
 for(const [next_action,next_renew,label] of [['reset',first,'Next traffic reset'],['renew',tenth,'Next renewal'],['renew_reset',tenth,'Next renewal and traffic reset']]){
  read['/api/clients/autorenew']={mode:'monthly',days:30,reset_traffic:true,expiry:tenth,next_action,next_renew};
  await openClientSettings('alex');await tick();
  assert.equal(fields['ar-next'].textContent,label+': '+new Date(next_renew*1000).toLocaleDateString('en-US'));
 }
 assert.match(openClientSettings.toString(),/Reset traffic on schedule/);
 assert.match(openClientSettings.toString(),/Сбрасывать трафик по расписанию/);
`)
}

func TestClientAutosaveRenewalReceipt(t *testing.T) {
	clientAutosaveJS(t, `
 const reset=fields['ar-reset'],status=fields['ar-mode-status'];
 reset.checked=true;reset.onchange();await tick();
 for(const wrong of [{days:7},{reset_traffic:false},{days:undefined},{reset_traffic:undefined}]){
  await reply({ok:true,...posts.at(-1).body,...wrong});
  assert.equal(status.dataset.state,'error',JSON.stringify(wrong));
  fields['ar-mode-retry'].onclick();await tick();
 }
 await reply({ok:true,...posts.at(-1).body});assert.equal(status.dataset.state,'saved');
 assert.deepEqual(notices,[]);
`)
}

func TestClientAutosaveGroupRenewal(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],mode=fields['ar-mode'],interval=fields['ar-days'],reset=fields['ar-reset'];
 group.value='home';group.onchange();
 for(const f of [mode,interval,reset])assert.equal(f.disabled,true,f.id);
 for(const f of [group,q,note,limit,days])assert(!f.disabled,f.id);
 edit(q,'75');edit(note,'draft');await tick();
 read['/api/clients/protocols'].squad_id='home';read['/api/clients/autorenew']={ok:false};
 await reply({ok:true,email:'alex',squad_id:'home'});
 for(const f of [mode,interval,reset])assert.equal(f.disabled,true,f.id);
 read['/api/clients/autorenew']={mode:'weekly',days:30,reset_traffic:false};
 fields['cl-squad-retry'].onclick();await tick();
 for(const f of [mode,interval,reset])assert.equal(f.disabled,false,f.id);
 assert.equal(q.value,'75');assert.equal(note.value,'draft');
 reset.checked=true;reset.onchange();await tick();
 assert.deepEqual(posts[1].body,{email:'alex',mode:'weekly',days:30,reset_traffic:true});
 await reply({ok:true,...posts[1].body});assert.deepEqual(notices,[]);
`)
}

func TestClientAutosaveGroupRenewalDraft(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],interval=fields['ar-days'];
 edit(interval,'12');interval.blur();await tick();await reply({ok:false,error:'offline'});
 group.value='home';group.onchange();await tick();
 read['/api/clients/protocols'].squad_id='home';read['/api/clients/autorenew'].mode='weekly';
 await reply({ok:true,email:'alex',squad_id:'home'});
 assert.equal(interval.value,'12');assert.equal(fields['ar-mode'].value,'weekly');
 fields['ar-mode-retry'].onclick();await tick();
 assert.deepEqual(posts[2].body,{email:'alex',mode:'weekly',days:12,reset_traffic:false});
 await reply({ok:true,...posts[2].body});assert.deepEqual(notices,[]);
`)
}

func TestClientAutosaveConfirmAndClose(t *testing.T) {
	clientAutosaveJS(t, `
 const dialog=fields.modal,btn=fields['cl-reset'];
 assert.equal(typeof btn.onclick,'function','the immediate reset needs a separate button');
 await btn.onclick();await tick();assert.equal(posts.length,0);
 approve=true;btn.onclick();await tick();assert.equal(posts.length,1);
 assert.deepEqual(posts[0].body,{email:'alex',settings_only:true,reset_used:true});
 await reply({ok:true,email:'alex',quota_bytes:10737418240,expiry:0});
 assert.equal(fields['cl-used'].textContent,'0 GB');
 approve=false;edit(q,'25');q.blur();await tick();
 closeModal();assert.equal(fields.modal,dialog);await reply({ok:false,error:'denied'});
 assert.equal(fields.modal,dialog);closeModal();await tick();
 assert.equal(fields.modal,dialog);assert.equal(q.value,'25');
 await openClientSettings('other');assert.equal(fields.modal,dialog);
 approve=true;closeModal();await tick();assert.equal(fields.modal,undefined);
`)
}

func TestClientAutosaveGroupAndProtocols(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],protocols=fields['cl-protos'];
 assert.equal(typeof group.onchange,'function','group selection must save immediately');
 boxes[1].checked=false;protocols.onchange();await tick();
 assert.deepEqual(posts[0].body,{email:'alex',protocols:['a']});
 await reply({ok:true,email:'alex',source:'client',effective:['a']});
 boxes[0].checked=false;protocols.onchange();await tick();assert.equal(posts.length,1);
 assert.equal(fields['cl-protos-status'].dataset.state,'error');
 boxes[0].checked=true;protocols.onchange();await tick();assert.equal(posts.length,1);
 group.value='home';group.onchange();await tick();
 assert.deepEqual(posts[1].body,{email:'alex',squad_id:'home'});
 edit(q,'75');edit(note,'draft');
 Object.assign(read['/api/clients/protocols'],{squad_id:'home',source:'client',effective:['a']});
 read['/api/clients'][0].quota_bytes=20*1073741824;
 read['/api/clients'][0].hwid_limit=5;read['/api/clients/autorenew'].mode='weekly';
 await reply({ok:true,email:'alex',squad_id:'home'});
 assert.equal(q.value,'75');assert.equal(note.value,'draft');assert.equal(+limit.value,5);
 assert.equal(fields['ar-mode'].value,'weekly');assert.equal(boxes[1].checked,false);
 q.blur();await tick();assert.equal(posts[2].body.quota_gb,75);await reply({ok:true,quota_bytes:75*1073741824,expiry:0});
 fields['cl-inherit'].onclick();await tick();assert.deepEqual(posts[3].body,{email:'alex',protocols:null});
 await reply({ok:true,email:'alex',source:'squad',effective:['b']});
 assert.equal(boxes[0].checked,false);assert.equal(boxes[1].checked,true);
 assert.equal(fields['cl-protos-status'].dataset.state,'saved');
 assert.deepEqual(notices,[],'the field indicator is enough');
`)
}

func TestClientAutosaveGroupReadFailure(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],state=fields['cl-squad-status'];
 group.value='home';group.onchange();await tick();
 read['/api/clients/protocols']={ok:false,error:'offline'};
 await reply({ok:true,email:'alex',squad_id:'home'});
 assert.equal(state.dataset.state,'error');
 read['/api/clients/protocols']={email:'alex',squad_id:'home',source:'squad',effective:['a']};
 fields['cl-squad-retry'].onclick();await tick();
 assert.equal(posts.length,1,'retry reading the defaults, never reapply them after an acknowledgement');
 assert.equal(state.dataset.state,'saved');assert.equal(boxes[1].checked,false);
 edit(q,'100');q.blur();await tick();await reply({ok:true,quota_bytes:0,expiry:0});
 assert.equal(fields['cl-quota-status'].dataset.state,'error','wrong quota in receipt');
`)
}

func TestClientAutosaveGroupInvalidatesLimits(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],auto=fields['ar-mode'],access=read['/api/clients/protocols'];
 edit(q,'50');q.blur();await tick();await reply({ok:true,quota_bytes:50*1073741824});
 edit(days,'1');days.blur();await tick();await reply({ok:true,expiry:Math.floor(Date.now()/1000)+86400});
 edit(limit,'4');limit.blur();await tick();await reply({ok:true,hwid_limit:4});
 auto.value='daily';auto.onchange();await tick();await reply({ok:true,mode:'daily',days:30,reset_traffic:false});
 boxes[1].checked=false;fields['cl-protos'].onchange();await tick();
 await reply({ok:true,email:'alex',source:'client',effective:['a']});
 const marks=[q,days,limit,auto,fields['cl-protos']].map(f=>fields[f.id+'-status']);
 for(const mark of marks)assert.equal(mark.dataset.state,'saved');
 group.value='home';group.onchange();await tick();
 read['/api/clients/protocols']={ok:false,error:'offline'};
 await reply({ok:true,email:'alex',squad_id:'home'});
 assert.equal(fields['cl-squad-status'].dataset.state,'error');
 for(const mark of marks)assert.notEqual(mark.dataset.state,'saved',mark.id);
 preset.onclick();await tick();assert.equal(posts.at(-1).body.quota_gb,50,'do not skip the old value');
 await reply({ok:true,quota_bytes:50*1073741824});
 edit(note,'draft');group.value='';group.onchange();await tick();
 assert.equal(posts.at(-1).body.squad_id,'');
 read['/api/clients/protocols']={...access,source:'client',effective:['a']};
 Object.assign(read['/api/clients'][0],{quota_bytes:50*1073741824,hwid_limit:6,expiry:0});
 read['/api/clients/autorenew'].mode='weekly';
 await reply({ok:true,email:'alex',squad_id:''});
 assert.equal(+limit.value,6);assert.equal(+days.value,0);assert.equal(+q.value,50);
 assert.equal(auto.value,'weekly');assert.equal(note.value,'draft');assert.deepEqual(notices,[]);
`)
}

func TestClientAutosaveLostGroupResponse(t *testing.T) {
	clientAutosaveJS(t, `
 const group=fields['cl-squad'],state=fields['cl-squad-status'],retry=fields['cl-squad-retry'];
 const access=read['/api/clients/protocols'],client=read['/api/clients'][0];
 preset.onclick();await tick();await reply({ok:true,quota_bytes:50*1073741824});
 group.value='home';group.onchange();await tick();
 read['/api/clients/protocols']={ok:false,error:'offline'};
 posts.at(-1).resolve(Promise.reject(Error('connection lost')));await tick();
 assert.equal(state.dataset.state,'error');assert.notEqual(fields['cl-quota-status'].dataset.state,'saved');
 edit(q,'50');q.blur();await tick();assert.equal(posts.at(-1).body.quota_gb,50);
 client.quota_bytes=50*1073741824;await reply({ok:true,...client});
 edit(days,'9');days.blur();await tick();assert.equal(posts.at(-1).body.days_left,9);
 client.expiry=Math.floor(Date.now()/1000)+9*86400;await reply({ok:true,...client});
 retry.onclick();await tick();
 assert.equal(posts.filter(p=>p.url==='/api/squads/assign').length,1,'never replay a lost assignment');
 assert.equal(state.dataset.state,'error');assert.equal(fields['cl-quota-status'].dataset.state,'saved');
 read['/api/clients/protocols']=access;
 retry.onclick();await tick();assert.equal(state.dataset.state,'error','wrong group is not confirmation');
 access.squad_id='home';edit(q,'75');edit(note,'draft');retry.onclick();await tick();
 assert.equal(state.dataset.state,'saved');assert.equal(posts.length,4);
 assert.equal(q.value,'75');assert.equal(note.value,'draft');assert.equal(+days.value,9);
 assert.equal(fields['cl-total'].textContent,'50 GB');assert.deepEqual(notices,[]);
`)
}

func TestClientAutosavePresetsAndUnlink(t *testing.T) {
	clientAutosaveJS(t, `
 preset.onclick();await tick();assert.equal(posts.length,1);
 assert.deepEqual(posts[0].body,{email:'alex',settings_only:true,quota_gb:50});
 await reply({ok:true,email:'alex',expiry:0,quota_bytes:50*1073741824});
 preset.onclick();await tick();assert.equal(posts.length,1);
 await unlink.onclick();await tick();assert.equal(posts.length,1);
 approve=true;unlink.onclick();await tick();assert.equal(posts[1].url,'/api/clients/devices/remove');
 assert.deepEqual(posts[1].body,{email:'alex',hwid:'device-a'});
 await reply({ok:false,error:'no'});assert(!unlink.removed);
 unlink.onclick();await tick();await reply({ok:true});assert(unlink.removed);
 assert.equal(fields['cl-devices'].textContent,'0/2');
 const p=fields['cl-protos'];boxes[1].checked=false;p.onchange();await tick();
 await reply({ok:true,email:'alex',source:'all',effective:['a','b']});
 assert.equal(fields['cl-protos-status'].dataset.state,'error','API must confirm the individual restriction');
 assert.equal(boxes[1].checked,false);
`)
}

func TestClientAutosaveLateOpenAndGroupChange(t *testing.T) {
	clientAutosaveJS(t, `
 const slow=openClientSettings('slow');
 await openClientSettings('alex');const current=fields['cl-quota'];
 finishSlow(Response.json(read['/api/clients/devices']));await slow;
 assert.equal(fields['cl-quota'],current);assert(current.isConnected);
 const group=fields['cl-squad'];
 group.value='home';group.onchange();await tick();
 group.value='family';group.onchange();await tick();
 read['/api/clients/protocols'].squad_id='home';await reply({ok:true,email:'alex',squad_id:'home'});
 assert.equal(boxes[0].disabled,true,'cannot edit a stale protocol set');
 assert.equal(posts[1].body.squad_id,'family');
 read['/api/clients/protocols'].squad_id='family';await reply({ok:true,email:'alex',squad_id:'family'});
 assert.equal(boxes[0].disabled,false);
`)
}

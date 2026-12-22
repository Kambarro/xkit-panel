package main

import "testing"

func nodeSettingsJS(t *testing.T) string {
	t.Helper()
	return uiFunctionBetween(t, "function bindNodeSettings(", "let passportPollTimer") + uiFunctionBetween(t, "async function saveNodeSettings(", "const metricPeriods=") + `
const node={id:'n',name:'Old',country:'DE',priority:2,price:0,capacity:0,note:''};
const __countries=[{code:'DE',ru:'Германия',en:'Germany'},{code:'NL',ru:'Нидерланды',en:'Netherlands'}];
const elements={},get=k=>elements['ns-'+k],state=k=>get(k+'-status')?.dataset.state;
function element(id){return {id,isConnected:true,dataset:{},style:{},setAttribute(k,v){this[k]=v},
 previousElementSibling:{tagName:'LABEL',append(item){elements[item.id]=item}},after(...items){items.forEach(item=>elements[item.id]=item)},blur(){return this.onblur?.()}}}
document.createElement=()=>element('');
document.getElementById=k=>elements[k];
const tick=()=>new Promise(r=>setImmediate(r)),listeners=new Map();
window.addEventListener=(name,fn)=>listeners.set(name,fn);
window.removeEventListener=(name,fn)=>{if(listeners.get(name)===fn)listeners.delete(name)};
function edit(k,value){const input=get(k);input.value=value;input.oninput?.()}
const enterField=k=>get(k).onkeydown?.({key:'Enter',preventDefault(){}});
function startCard(){
 elements.modal={...element('modal'),querySelector:()=>null};
 elements['node-page']??={...element('node-page'),querySelector:()=>null};
 for(const [k,v] of Object.entries(node))elements['ns-'+k]={...element('ns-'+k),value:String(v)};
 get('note').previousElementSibling=null;
 get('country').list={options:[],append(item){this.options.push(item)}};
 bindNodeSettings(node.id,node);
}
`
}

func nodeAutosave(t *testing.T, checks string) {
	t.Helper()
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "function modal(html){", "function toast(")+uiFunctionBetween(t, "let nqPeriod=", "async function resetNodeQuality(")+`
const assert=require('node:assert/strict'),BASE='/panel',locale='ru',tr=ru=>ru;
const document={querySelectorAll:()=>[],querySelector:()=>({id:'nodes'})},window={},setNqPeriod=()=>{};
const refreshes=[],loadScreen=async id=>refreshes.push(id),flag=()=>'';
`+nodeSettingsJS(t)+`
const reads=[],posts=[],questions=[],notices=[],toast=x=>notices.push(x),applyExpert=()=>{};
let expertMode=true,approve=false,respond=body=>Response.json({ok:true,node:{ID:'n',Country:body.country,Priority:body.priority,Note:body.note,Name:body.name}});
async function askPanel(message){questions.push(message);return approve}
async function fetch(url,opts){
 if(url===BASE+'/api/nodes'){reads.push(opts);return Response.json([node])}
 const body=JSON.parse(opts.body);posts.push(body);return respond(body);
}
(async()=>{
 startCard();
 const dialog=elements.modal;
 Object.assign(dialog,{open:true,innerHTML:'settings',firstElementChild:{focus(){}},close(){this.open=false},remove(){delete elements.modal}});
`+checks+`
 assert.deepEqual(notices,[]);
})().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeSettingsAutosaveValidation(t *testing.T) {
	nodeAutosave(t, `
 for(const [key,values] of Object.entries({name:['','  ','<bad>'],priority:['','-1','1.5','2x','9007199254740992'],
  price:['','-0.01','0.001','1e3','1USD','9007199254740993'],capacity:['','1.2','-1','100001']})){
  for(const value of values){
   edit(key,value);await get(key).blur();assert.equal(posts.length,0,key+' '+value);
   assert.equal(state(key),'error');assert.equal(get(key).value,value);
  }
 }
 edit('priority','0');await get('priority').blur();assert.deepEqual(posts,[{id:'n',priority:0}]);
 edit('priority','0');await enterField('priority');assert.equal(posts.length,1);
`)
}

func TestNodeSettingsAutosaveCountry(t *testing.T) {
	nodeAutosave(t, `
 const country=get('country');
 assert.deepEqual(country.list.options.map(x=>x.value),['DE','NL'],'cached reference after reopening');
 for(const text of ['','Нидер','Nether','XX','DE extra']){
  edit('country',text);await country.blur();assert.deepEqual(posts,[]);assert.equal(state('country'),'error');
 }
 edit('country',' Германия ');await country.blur();assert.deepEqual(questions,[]);assert.deepEqual(posts,[]);
 edit('country','netherlands');await enterField('country');await country.blur();
 assert.equal(questions.length,1);assert.match(questions[0],/балансир/i);assert.deepEqual(posts,[]);assert.equal(country.value,'DE');
 approve=true;
 for(const [text,code] of [[' Нидерланды ','NL'],['germany','DE'],['nl','NL']]){
  edit('country',text);await country.blur();assert.equal(state('country'),'saved');assert.equal(country.value,code);
  assert.deepEqual(posts.at(-1),{id:'n',country:code});
 }
 assert.equal(questions.length,4);assert.equal(posts.length,3);
`)
}

func TestNodeSettingsAutosaveReceiptAndRetry(t *testing.T) {
	nodeAutosave(t, `
 const good=respond,note=get('note'),valid={ok:true,node:{ID:'n',Note:'draft',TunnelCfg:'SECRET'}};
 for(const fail of [()=>Response.json(valid,{status:500}),()=>new Response('<html>SECRET</html>'),()=>{throw Error('SECRET')},
  ()=>Response.json({...valid,ok:1}),()=>Response.json({...valid,node:{ID:'other',Note:'draft'}}),
  ()=>Response.json({...valid,node:{ID:'n',note:'draft'}}),()=>Response.json({...valid,node:{ID:'n',Note:'other'}})]){
  respond=fail;edit('note','draft');const before=posts.length;await note.blur();await tick();
  assert.equal(posts.length,before+1);assert.equal(state('note'),'error');assert.equal(note.value,'draft');
  const status=get('note-status');assert.ok(status.textContent);assert.doesNotMatch(status.textContent,/SECRET|✓/);
  await note.blur();assert.equal(posts.length,before+1,'never retry on a stray blur');
  const retry=get('note-retry');assert.ok(retry&&!retry.hidden,'manual retry beside input');
  respond=good;await retry.onclick();await tick();assert.equal(state('note'),'saved');assert.equal(retry.hidden,true);
  assert.equal(posts.length,before+2);assert.deepEqual(posts.at(-1),{id:'n',note:'draft'});
  edit('note','');await note.blur();assert.equal(state('note'),'saved');
 }
 respond=()=>{throw Error('lost')};edit('note','applied');await note.blur();assert.equal(state('note'),'error');
 const before=posts.length;node.note='applied';await get('note-retry').onclick();await tick();
 assert.equal(posts.length,before,'check server before resending a lost write');assert.equal(reads.at(-1).cache,'no-store');
 assert.equal(state('note'),'saved');
`)
}

func TestNodeSettingsAutosaveEditsInFlight(t *testing.T) {
	nodeAutosave(t, `
 const note=get('note'),name=get('name'),replies=[];
 respond=()=>new Promise(resolve=>replies.push(data=>resolve(Response.json({ok:true,node:{ID:'n',...data}}))));
 edit('name','first');enterField('name');name.blur();await tick();assert.equal(posts.length,1);
 document.activeElement=note;edit('note','typing');replies[0]({Name:'first',Note:'old'});await tick();
 assert.equal(document.activeElement,note);assert.equal(note.value,'typing');assert.equal(state('name'),'saved');
 note.blur();edit('note','later');await tick();replies[1]({Note:'typing'});await tick();
 assert.notEqual(state('note'),'saved','old ack must not confirm a new draft');assert.equal(note.value,'later');
 assert.equal(posts.length,2,'typing alone is not a commit');
 note.blur();edit('note','typing');note.blur();await tick();assert.equal(posts.length,3,'serialize the same field');
 replies[2]({Note:'later'});await tick();assert.equal(posts.length,4);assert.deepEqual(posts[3],{id:'n',note:'typing'});
 replies[3]({Note:'typing'});await tick();assert.equal(state('note'),'saved');
 edit('note','old');note.blur();edit('note','queued');note.blur();edit('note','not committed');
 replies[4]({Note:'old'});await tick();assert.equal(posts.length,5,'never flush newer keystrokes on older blur');
 assert.equal(note.value,'not committed');assert.notEqual(state('note'),'saved');
`)
}

func TestNodeSettingsAutosaveModalGuard(t *testing.T) {
	nodeAutosave(t, `
 const note=get('note');let finish;
 respond=()=>new Promise(resolve=>finish=resolve);
 document.activeElement=note;edit('note','hold');closeModal();await tick();
 assert.ok(dialog.open,'Escape before blur');assert.deepEqual(posts,[{id:'n',note:'hold'}]);
 await openNodeQuality('n','Old');assert.equal(dialog.innerHTML,'settings');
 closeModal();await tick();assert.ok(dialog.open);assert.equal(posts.length,1);
 let blocked=false;listeners.get('beforeunload')?.({preventDefault(){blocked=true}});assert.ok(blocked);
 finish(new Response('login'));await tick();assert.equal(note.value,'hold');assert.equal(state('note'),'error');
 await openNodeQuality('n','Old');assert.equal(dialog.innerHTML,'settings');
 closeModal();await tick();assert.ok(dialog.open);assert.equal(questions.length,1);assert.equal(posts.length,1);
 approve=true;closeModal();await tick();assert.ok(!dialog.open);assert.equal(listeners.size,0);
`)
}

func TestNodeSettingsAutosaveGuardReleasedOnTransition(t *testing.T) {
	nodeAutosave(t, `
 let finish;respond=()=>new Promise(resolve=>finish=resolve);
 edit('name','New');get('name').blur();await tick();await openNodeQuality('n','Old');
 assert.equal(dialog.innerHTML,'settings');finish(Response.json({ok:true,node:{ID:'n',Name:'New'}}));await tick();
 assert.ok(dialog.open);assert.equal(state('name'),'saved');
 await openNodeQuality('n','New');assert.match(dialog.innerHTML,/nq-body/);assert.equal(listeners.size,0);
 dialog.clientGuard=()=>false;closeModal();assert.ok(dialog.open);delete dialog.clientGuard;
 dialog.querySelector=s=>s==='[data-rent]'?{waitForRent:()=>true}:null;
 assert.equal(modal('new'),false);closeModal();assert.ok(dialog.open);
 dialog.querySelector=()=>null;closeModal();assert.ok(!dialog.open);
`)
}

func TestNodeSettingsRefreshOnExit(t *testing.T) {
	for _, key := range []string{"name", "country", "priority"} {
		t.Run(key, func(t *testing.T) {
			nodeAutosave(t, `
 const key='`+key+`';approve=true;
 edit('note','draft');edit(key,{name:'New',country:'NL',priority:'0'}[key]);await get(key).blur();
 assert.equal(state(key),'saved');await openNodeQuality('n','New');
 assert.equal(dialog.innerHTML,'settings');assert.equal(get('note').value,'draft');assert.deepEqual(refreshes,[]);
 await get('note').blur();assert.deepEqual(refreshes,[]);
 if(key!=='priority'){await openNodeQuality('n','New');assert.match(dialog.innerHTML,/nq-body/);assert.deepEqual(refreshes,['nodes'])}
 closeModal();await tick();assert.deepEqual(refreshes,['nodes']);
`)
		})
	}
}

func TestNodeSettingsRefreshKeepsDrafts(t *testing.T) {
	nodeAutosave(t, `
 let draft=true;const rent={hasDraft:()=>draft};
 elements['node-page'].querySelector=()=>rent;
 dialog.querySelector=k=>k==='[data-rent]'?rent:null;
 document.querySelector=()=>({id:'bal'});
 bindNodeSettings('n',node);edit('name','New');await get('name').blur();
 await openNodeQuality('n','New');assert.equal(dialog.innerHTML,'settings');assert.deepEqual(refreshes,[]);
 draft=false;await openNodeQuality('n','New');assert.match(dialog.innerHTML,/nq-body/);
 assert.deepEqual(refreshes,['bal-nodes'],'do not reload the balancer form');
`)
}

func TestNodeActionsRequireCleanCard(t *testing.T) {
	for _, action := range []string{"toggleNode('n',false)", "stopNodeAWG('n',button)"} {
		t.Run(action, func(t *testing.T) {
			runUIJavaScript(t, rentFormJS(t)+nodeSettingsJS(t)+uiFunctionBetween(t, "function closeModal(){", "function toast(")+uiFunctionBetween(t, "async function toggleNode(", "async function deleteNodeUI(")+uiFunctionBetween(t, "async function stopNodeAWG(", "async function openNodeAgent(")+`
 const expertMode=true,button=element('node-awg-stop'),page=elements['node-page']=element('node-page');
 const act=()=>`+action+`,requests=[],notices=[],refreshes=[],toast=(text,ok)=>notices.push(ok),show=id=>refreshes.push(id),loadScreen=async id=>show(id);
 document.querySelector=s=>s==='main section:not(.hidden)'?{id:'nodes'}:root;
 let yes=false,questions=0,reply,finish,closed=false,failRead=true;
 async function askPanel(){questions++;return yes}
 async function fetch(url,o){
   if(url.includes('/rental'))return o.body?{status:409}:failRead?{status:503}:Response.json({ok:true,target:'node',id:'n',today:'2028-03-01',expiry:0,date:'',days:0});
   if(url.endsWith('/settings'))return new Promise(r=>finish=r);
   if(url.endsWith('/nodes'))return Response.json([{...node,note:'draft'}]);
   requests.push([url,JSON.parse(o.body)]);return reply();
 }
 (async()=>{
   modal(rentEditor());const loading=bindRent('node','n');
   page.querySelector=s=>s==='[data-rent]'?root:null;
   startCard();const dialog=elements.modal;
   Object.assign(dialog,{querySelector:page.querySelector,close(){closed=true},remove(){page.isConnected=button.isConnected=false}});
   await loading;assert.equal(fields.status.dataset.state,'error');
   await act();assert.equal(questions,1,'failed initial rental GET must not block confirmation');
   assert.ok(dialog.nodeGuard(),'failed initial GET must not prevent switching cards');
   questions=0;yes=true;failRead=false;await fields.reload.onclick();bindNodeSettings('n',node);
   const guard=dialog.nodeGuard;
   async function blocked(){await act();assert.equal(requests.length,0);assert.equal(questions,0);assert.equal(dialog.nodeGuard,guard);assert.equal(guard(),false);assert.ok(!closed)}
   edit('note','draft');await blocked();const save=get('note').blur();await blocked();
   finish(Response.json({ok:false}));await save;assert.equal(state('note'),'error');await blocked();
   assert.equal(get('note').value,'draft');await get('note-retry').onclick();assert.equal(state('note'),'saved');
   edit('priority','');await get('priority').blur();await blocked();
   edit('priority','2');await get('priority').blur();
   type('+');await blocked();await fields.days.onblur();await blocked();
   for(const action of [()=>{type('+30');return enter()},fields.plus.onclick,fields.forever.onclick]){
     const pending=action();assert.ok(page.hasDraft(),'pending rental POST');await pending;
     assert.equal(fields.status.dataset.state,'error');await blocked();
     assert.equal(fields.days.value,action===fields.forever.onclick?'':'+30');
     failRead=true;const reread=fields.reload.onclick();assert.ok(page.hasDraft());await reread;
     assert.equal(fields.status.dataset.state,'error');await blocked();
     failRead=false;await fields.reload.onclick();assert.ok(!page.hasDraft());
   }
   yes=false;await act();assert.equal(questions,1);assert.equal(requests.length,0);assert.ok(!page.inert);
   yes=true;reply=()=>{throw Error('offline')};await act();assert.equal(requests.length,1);
   assert.equal(notices.at(-1),false);assert.ok(!page.inert&&!button.disabled&&!closed);assert.ok(elements.modal.nodeGuard);
   reply=()=>new Promise(r=>finish=r);const running=act();await tick();assert.ok(page.inert);
   closeModal();assert.ok(!closed);await act();assert.equal(requests.length,2);
   finish(Response.json({ok:true,id:'n',enabled:false,running:false}));await running;
   assert.ok(closed);assert.deepEqual(refreshes,['nodes']);
 })().catch(e=>{console.error(e);process.exitCode=1});`)
		})
	}
}

func TestStopNodeAWGRefreshesVisibleList(t *testing.T) {
	runUIJavaScript(t, rentFormJS(t)+nodeSettingsJS(t)+uiFunctionBetween(t, "function closeModal(){", "function toast(")+
		uiFunctionBetween(t, "async function confirmNodeAction(", "async function deleteNodeUI(")+
		uiFunctionBetween(t, "async function stopNodeAWG(", "async function openNodeAgent(")+
		uiFunctionBetween(t, "async function loadScreen(", "window.__provisionWatch=")+`
 const expertMode=true,askPanel=async()=>true,toast=()=>{},refreshes=[],refreshBalancerMenu=()=>{};
 const applyExpert=()=>{},loadNodesQuality=()=>{},pollProvisioningNodes=()=>{},trafficHeaderLabel=()=>'';
 const loadDash=()=>refreshes.push('dash'),setPlacement=()=>{},flag=()=>'';
 const readPlacement=async()=>{refreshes.push('bal-nodes');return {countries:[{country:'DE',nodes:[node]}],assignments:[]}};
 const loadBalancerSettings=()=>refreshes.push('reset balancer settings');
 elements['assign-search']=element('assign-search');elements['assign-search'].value='';
 for(const id of ['country-groups','assign-table','assign-cards','nodes-table','nodes-cards'])elements[id]=element(id);
 async function fetch(url,o){
   if(url===BASE+'/api/nodes'){refreshes.push('nodes');return Response.json([])}
   assert.equal(url,BASE+'/api/nodes/awg-cascade');assert.deepEqual(JSON.parse(o.body),{id:'n',action:'stop'});
   return Response.json({ok:true,running:false});
 }
 (async()=>{
   for(const screen of ['bal','dash','nodes']){
     document.querySelector=s=>s==='main section:not(.hidden)'?{id:screen}:null;
     refreshes.length=0;startCard();const dialog=elements.modal;
     Object.assign(dialog,{open:true,close(){this.open=false},remove(){delete elements.modal}});
     elements['node-page'].refreshList=screen==='bal';
     await stopNodeAWG('n',element('stop'));await tick();
     assert.ok(!dialog.open&&!dialog.nodeGuard);
     assert.deepEqual(refreshes,[screen==='bal'?'bal-nodes':screen],screen);
     if(screen==='bal')assert.match(elements['country-groups'].innerHTML,/data-node-id="n"/);
   }
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

func TestNodeSettingsAutosaveUncertainCountry(t *testing.T) {
	nodeAutosave(t, `
 approve=true;respond=()=>{throw Error('lost')};edit('country','NL');await get('country').blur();
 assert.equal(state('country'),'error');node.country='NL';approve=false;
 await get('country-retry').onclick();assert.equal(questions.length,1,'no second confirmation just to read back');
 assert.equal(posts.length,1);assert.equal(get('country').value,'NL');assert.equal(state('country'),'saved');
`)
}

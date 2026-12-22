package main

import "testing"

func TestFirstSetupQRApplyAndResume(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	runUIJavaScript(t, wizard+`
const assert=require('node:assert/strict'),BASE='/test',locale='ru',escHtml=String;
const path=BASE+'/api/wizard/subscription?revision=7',reads=[];
let html='',revision=7,ok=true;
const modal=v=>html=v,document={getElementById:()=>({})};
const fetch=async (url,options={})=>{
 if(options.method==='POST')return {ok:true,json:async()=>({ok:true,revision:7})};
 reads.push([url,options.cache]);
 return {ok,json:async()=>({step:3,revision,all_ok:true,links:['profile'],subscription_url:'https://test.invalid/sub/demo',subscription_qr:'data:image/png;base64,AAAA'})};
};
(async()=>{
 wizStep=2;wizRevision=5;await wizApply();
 assert.deepEqual(reads.splice(0),[[path,'no-store']]);assert.match(html,/wiz-qr/);
 const resume=()=>openWizard({wizard_step:3,wizard_revision:7,wizard_selection:['reality']});
 await resume();assert.deepEqual(reads.splice(0),[[path,'no-store']]);assert.match(html,/wiz-qr/);
 revision=6;await resume();assert.doesNotMatch(html,/wiz-qr|sub\/demo/);
 revision=7;ok=false;await resume();assert.doesNotMatch(html,/wiz-qr|sub\/demo/);
 assert.deepEqual(reads,[[path,'no-store'],[path,'no-store']]);
})().catch(err=>{console.error(err);process.exitCode=1;});`)
}

func TestFirstSetupBackAfterFailedPrepare(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	runUIJavaScript(t, wizard+`
const assert=require('node:assert/strict'),BASE='',locale='ru';
let html='',writes=[],statusOK=true,server={wizard_step:1,wizard_revision:6,wizard_selection:['xhttp']};
const modal=s=>html=s;
const fetch=async (path,options={})=>{
 if(options.method==='POST'){
  writes.push(JSON.parse(options.body));
  return {ok:false,status:503,json:async()=>({ok:false,failed:'xray',revision:6})};
 }
 if(path==='/api/setup-status')return {ok:true,json:async()=>({...server,wizard_busy:false,wizard_step:2})};
 if(path.startsWith('/api/setup-status?'))return {ok:statusOK,json:async()=>server};
 if(path.endsWith('/checklist'))return {ok:true,json:async()=>({all_ok:true,results:{xray:true}})};
 return {ok:true,json:async()=>({protocols:[{id:'xhttp',available:true}]})};
};
(async()=>{
 wizStep=1;wizRevision=5;
 await wizSaveProtocols({preventDefault(){},target:{querySelectorAll:()=>[{value:'xhttp'}]}});
 assert.match(html,/Нет связи с Xray/);
 assert.equal(wizRevision,5,'failed POST does not confirm progress');
 await wizBack();
 assert.match(html,/value="xhttp" checked/,'return to the saved choice after 503');
 assert.equal(wizRevision,6);
 await wizBack();
 assert.deepEqual(writes,[{setup:'prepare',selected:['xhttp'],revision:5}]);
 server={...server,wizard_step:3,wizard_revision:7};
 await wizBack();assert.equal(wizRevision,6,'borrowed a newer revision');
 server={...server,wizard_revision:6};statusOK=false;
 await wizBack();assert.equal(writes.length,1,'rewound newer or unconfirmed progress');
 server={...server,wizard_step:1,wizard_revision:7,wizard_busy:true};statusOK=true;
 await wizBack();assert.equal(writes.length,1,'auto-connected after another tab finished preparing');
})().catch(err=>{console.error(err);process.exitCode=1;});`)
}

func TestFirstSetupBackAfterSeenRestoreError(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	restore := uiFunctionBetween(t, "function restoreStep(", "// ===== WEBHOOK")
	runUIJavaScript(t, wizard+restore+`
const assert=require('node:assert/strict'),BASE='/test',locale='ru',unit='xkit-restore-123';
const server={wizard_step:3,wizard_revision:6,wizard_selection:['xhttp'],restore_unit:unit};
const saved=new Map(),writes=[],reads=[];
const localStorage={getItem:k=>saved.get(k)||null,setItem:(k,v)=>saved.set(k,v)};
const sessionStorage={...localStorage,removeItem:k=>saved.delete(k)};
let html='',controls={};
const document={getElementById:id=>controls[id]},modal=s=>{html=s;controls={'restore-status':{},'restore-back':{}}};
const ok=d=>({ok:true,json:async()=>d});
const fetch=async (path,options={})=>{
 if(options.method==='POST'){writes.push(JSON.parse(options.body));return ok({ok:true,revision:7});}
 if(path.endsWith('/restore/status')){reads.push(path);return ok({unit,state:'error',error:'fixture failure'});}
 if(path.includes('/setup-status'))return ok(server);
 if(path.endsWith('/protocols'))return ok({protocols:[{id:'xhttp',available:true}]});
 return ok({all_ok:false,results:{xray:false}});
};
(async()=>{
 wizRevision=6;wizStep=3;
 await wizBack();assert.match(controls['restore-status'].textContent,/fixture failure/);
 assert.equal(writes.length,0,'unseen restore must take priority');
 await wizBack();assert.match(html,/value="xhttp" checked/,'seen restore error reopened step 3');
 assert.deepEqual(writes,[{setup:'draft',selected:['xhttp'],revision:6}]);
 assert.equal(reads.length,1,'replayed a terminal restore');
 server.wizard_revision=8;
 await wizBack();assert.equal(wizRevision,7,'borrowed a newer revision after restore');
 server.wizard_revision=7;
 sessionStorage.setItem('restore-pending:'+BASE,JSON.stringify({unit:'xkit-restore-999'}));
 for(server.restore_unit of [unit,'']){
  await wizBack();assert.match(controls['restore-status'].textContent,/не подтверждён/);
 }
 sessionStorage.setItem('restore-pending:'+BASE,JSON.stringify({unit,dismissed:true}));
 server.restore_unit='xkit-restore-999';
 await wizBack();
 assert.equal(writes.length,1,'rewound newer setup or ignored pending restore');
})().catch(err=>{console.error(err);process.exitCode=1;});`)
}

func TestFirstSetupStaleTab(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	runUIJavaScript(t, wizard+`
const assert=require('node:assert/strict'),BASE='',locale='ru';
let writes=0,closed=0,html='',server={wizard_step:1,wizard_revision:6,wizard_selection:['xhttp']};
const document={getElementById:id=>id==='wiz-working'?{}:null},closeModal=()=>closed++,modal=s=>html=s;
const fetch=async (path,options={})=>{
 if(options.method==='POST')writes++;
 return {ok:true,json:async()=>path.includes('protocols')?{ok:true,revision:7,protocols:[]}:server};
};
(async()=>{
 wizRevision=2;wizStep=3;
 await wizBack();assert.equal(writes,0,'old tab modified newer setup');
 server={wizard_done:true};await checkSetup();assert.equal(closed,1,'working dialog stayed open');
 server={wizard_skipped:true};await checkSetup();assert.equal(closed,2,'skipped setup left the dialog open');
})().catch(err=>{console.error(err);process.exitCode=1;});`)
}
func TestFirstSetupReviewNeverAutoApplies(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	runUIJavaScript(t, wizard+`
 const assert=require('node:assert/strict'),BASE='',locale='ru';
 let html='',writes=[],revision=4;
 const modal=v=>html=v,document={getElementById:()=>null};
 const fetch=async (path,options={})=>{
  if(options.method==='POST') {writes.push(JSON.parse(options.body));return {ok:true,json:async()=>({ok:true,revision:5})}}
  return {ok:true,json:async()=>({step:2,revision,all_ok:true})};
 };
 (async()=>{
  await openWizard({wizard_step:2,wizard_revision:4,wizard_selection:['xhttp']});
  assert.match(html,/wiz-apply/);assert.match(html,/XHTTP/);assert.doesNotMatch(html,/wiz-qr/);
  revision++;await renderWizard();assert.doesNotMatch(html,/wiz-apply/);assert.equal(writes.length,0);
  wizDraft({querySelectorAll:()=>[]});await wizPending;
  assert.deepEqual(writes,[{setup:'draft',selected:[],revision:4}]);
 })().catch(err=>{console.error(err);process.exitCode=1;});`)
}

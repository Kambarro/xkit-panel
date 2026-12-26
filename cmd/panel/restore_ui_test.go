package main

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func runUIJavaScript(t *testing.T, script string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("UI JavaScript failed: %v\n%s", err, output)
	}
}

func uiFunctionBetween(t *testing.T, start, end string) string {
	t.Helper()
	html := nodeControlsHTML(t)
	a := strings.Index(html, start)
	if a < 0 {
		t.Fatalf("UI function %q not found", start)
	}
	b := strings.Index(html[a:], end)
	if b < 0 {
		t.Fatalf("end %q not found for %q", end, start)
	}
	return html[a : a+b]
}

func uiEscapingFunction(t *testing.T) string {
	t.Helper()
	escape := regexp.MustCompile(`(?m)^function escHtml\(s\)\{[^\n]*\}`).FindString(nodeControlsHTML(t))
	if escape == "" {
		t.Fatal("HTML escaping helper not found")
	}
	return escape
}

func restoreJS(t *testing.T) string {
	t.Helper()
	return uiEscapingFunction(t) + "\n" + uiFunctionBetween(t, "async function openRestoreUpload()", "// ===== WEBHOOK") + `
const assert=require('node:assert/strict'),BASE='/test',unit='xkit-restore-123';
let locale='ru', html='', controls={}, step=0, back='', saved=new Map(), timers=[];
const document={getElementById:id=>controls[id]||null};
const localStorage={getItem:k=>saved.get(k)||null,setItem:(k,v)=>saved.set(k,v)};
const wizWelcome=()=>back='welcome',openBackupConfig=()=>back='settings';
const wizProgress=(n,labels)=>{step=n;assert.equal(labels.length,3);return labels.join(' ')};
const wizModal=value=>{
 html=value;controls={};
 for(const m of html.matchAll(/\bid="([^"]+)"/g))controls[m[1]]={textContent:'',style:{},disabled:html.split(m[0])[1].split('>')[0].includes('disabled')};
};
const modal=wizModal,setTimeout=fn=>timers.push(fn);
const report={unit,archive_path:'a'.repeat(32),has_db:true,clients:0,nodes:0,protocols:1,rules:2,created:'mock-date'};
const ok=data=>({ok:true,status:200,json:async()=>data});
`
}

func TestRestoreReportTreatsArchiveMetadataAsText(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
const hostile='<img src=x onerror=alert(1)>';
for(const lang of ['ru','en']){
 locale=lang;
 showRestoreReport({...report,archive_domain:hostile,archive_version:hostile,
   clients:hostile,nodes:hostile,warnings:[hostile],transfers:[hostile],
   archive_path:"token'\" onclick=\"alert(1)"}, hostile+'.tar.gz');
 assert.ok(!html.includes('<img '), 'archive metadata became executable HTML');
 assert.ok(html.includes('&lt;img '), 'archive metadata must remain visible as escaped text');
 assert.ok(!html.includes('onclick="alert(1)'), 'archive token escaped into an event handler');
 assert.ok(controls['restore-next'].disabled);
}
`)
}

func TestRestoreWizardBackBeforeConfirmation(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
let analyzes=0;
const fetch=async (url,opt)=>{
 assert.equal(url,BASE+'/api/restore/analyze');assert.equal(opt.method,'POST');assert.ok(opt.body.has('archive'));
 analyzes++;return ok(report);
};
(async()=>{
 for(const lang of ['ru','en']){
 locale=lang;controls={};
 await openRestoreUpload();controls['restore-back'].onclick();assert.equal(back,'settings');
 controls['setup-clean']={};await openRestoreUpload();assert.equal(step,1);
 await controls['restore-file'].onchange({target:{files:[new File(['test'],'test.tar.gz')]}});
 assert.equal(step,2);assert.ok(html.includes('mock-date'));assert.ok(!html.includes(report.archive_path));
 assert.ok(!controls['restore-apply']);controls['restore-next'].onclick();assert.equal(step,3);
 assert.ok(html.includes('test.tar.gz'));assert.ok(controls['restore-apply']);assert.ok(!html.includes(report.archive_path));
 controls['restore-back'].onclick();assert.equal(step,2);controls['restore-back'].onclick();assert.equal(step,1);
 controls['restore-back'].onclick();assert.equal(back,'welcome');
 }
 assert.equal(analyzes,2);
})().catch(error=>{console.error(error);process.exitCode=1;});`)
}

func TestRestorePollReportsFailureWithoutReloading(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
let status='error',reads=0;
const fetch=async(url,opt)=>{
 assert.equal(url,BASE+'/api/restore/status');assert.ok(!opt.method || opt.method==='GET');reads++;
 return ok({state:status,unit,error:'fixture restore failure'});
};
(async()=>{
 for(const state of ['error','failed']){
  saved.clear();status=state;
  await resumeRestore(unit);
  assert.ok(controls['restore-status'].textContent.includes('fixture restore failure'));
  assert.equal(timers.length,0,'a failed restore is terminal, do not loop/reload');
  const n=reads;await resumeRestore(unit);assert.equal(reads,n,'do not replay a terminal status on login');
 }
})().catch(error=>{console.error(error);process.exitCode=1;});`)
}

func restoreSetupJS(t *testing.T) string {
	t.Helper()
	return restoreJS(t) + uiFunctionBetween(t, "async function checkSetup()", "function wizWelcome(") + `
const sessionStorage={...localStorage,removeItem:k=>saved.delete(k)};
let setup={restore_unit:unit},result={state:'error',unit,message:'fixture failure'},requests=[];
const closeModal=()=>{controls={};};
const fetch=async (url,opt)=>{
 requests.push([url,opt.method||'GET']);
 if(url===BASE+'/api/setup-status')return ok(setup);
 if(url===BASE+'/api/restore/status')return ok(result);
 throw Error('unexpected request');
};
`
}

func TestRestoreCheckSetupContinuesAfterSeenError(t *testing.T) {
	runUIJavaScript(t, restoreSetupJS(t)+`
(async()=>{
 await checkSetup();
 assert.match(controls['restore-status'].textContent,/fixture failure/);
 assert.equal(back,'');
 closeModal();await checkSetup();
 assert.equal(back,'welcome','seen error must not suppress clean setup');
 assert.equal(requests.length,3,'do not replay a terminal status');
 // The result was seen in another tab while this tab was disconnected.
 back='';sessionStorage.setItem('restore-pending:'+BASE,JSON.stringify({unit}));
 await checkSetup();
 assert.equal(back,'welcome');
 assert.equal(sessionStorage.getItem('restore-pending:'+BASE),null);
})().catch(error=>{console.error(error);process.exitCode=1;});`)
}

func TestRestoreCheckSetupKeepsExpectedUnit(t *testing.T) {
	for _, other := range []string{"", "xkit-restore-999"} {
		t.Run("server-"+other, func(t *testing.T) {
			runUIJavaScript(t, restoreSetupJS(t)+`
(async()=>{
 locale='en';setup.restore_unit='`+other+`';
 result={unit:'xkit-restore-999',state:'done'};
 // A tab from before the update may still have the old five-minute deadline.
 sessionStorage.setItem('restore-pending:'+BASE,JSON.stringify({unit,until:Date.now()-1}));
 await checkSetup();
 assert.equal(back,'','must not select clean setup while a result is pending');
 assert.match(controls['restore-status'].textContent,/not confirmed/i);
 assert.ok(!controls['restore-apply']);
 await controls['restore-back'].onclick();
 assert.equal(back,'welcome');
 assert.ok(!controls['restore-status']);
 assert.ok(!localStorage.getItem('restore-seen:'+BASE),'foreign receipt marked seen');
 assert.ok(requests.every(([,method])=>method==='GET'));
 assert.equal(timers.length,0);
})().catch(error=>{console.error(error);process.exitCode=1;});`)
		})
	}
}

func TestRestoreLostApplyResponseOnlyPollsExpectedUnit(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
let requests=[],responses=[{state:'done',unit:'xkit-restore-9'},{state:'error',message:'wrong job'},null,{state:'running',unit},{state:'done',unit}];
const fetch=async (url,opt)=>{
 requests.push(url);
 if(url.endsWith('/apply')){
   assert.deepEqual(JSON.parse(opt.body),{archive_path:report.archive_path,unit});
   assert.equal(opt.method,'POST');throw Error('response lost');
 }
 assert.equal(url,BASE+'/api/restore/status');assert.ok(!opt.method || opt.method==='GET');
 const d=responses.shift();if(!d)throw Error('offline');return ok(d);
};
(async()=>{
 locale='en';showRestoreReport(report,'fixture.tar.gz');controls['restore-next'].onclick();
 const apply=controls['restore-apply'].onclick;
 await Promise.all([apply(),apply()]);
 for(let i=0;i<4;i++){
  assert.doesNotMatch(controls['restore-status'].textContent,/complete|wrong job/i);
  assert.equal(timers.length,1);await timers.shift()();
 }
 assert.match(controls['restore-status'].textContent,/complete/i);
 assert.equal(timers.length,0);
 assert.deepEqual(requests,[BASE+'/api/restore/apply',...Array(5).fill(BASE+'/api/restore/status')]);
 assert.ok(!JSON.stringify([...saved]).includes(report.archive_path));
})().catch(error=>{console.error(error);process.exitCode=1;});`)
}

func TestRestoreReLoginCannotAttributeOtherResult(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
const sessionStorage={...localStorage,removeItem:k=>saved.delete(k)};
let calls=0,id='xkit-restore-999',expired=true;
const fetch=async url=>{
 if(url.endsWith('/apply')){calls++;throw Error('response lost');}
 assert.equal(url,BASE+'/api/restore/status');
 return expired?{status:401}:ok({unit:id,state:'done'});
};
(async()=>{
 locale='en';showRestoreReport(report,'fixture.tar.gz');controls['restore-next'].onclick();
 await controls['restore-apply'].onclick();
 assert.match(controls['restore-status'].textContent,/Sign in again/);
 assert.equal(timers.length,0);
 expired=false;controls={};await resumeRestore(id);
 assert.doesNotMatch(controls['restore-status'].textContent,/complete/i);
 id=unit;await resumeRestore(unit);assert.match(controls['restore-status'].textContent,/complete/i);
 assert.equal(calls,1);assert.ok(!JSON.stringify([...saved]).includes(report.archive_path));
})().catch(error=>{console.error(error);process.exitCode=1;});`)
}

func TestProtocolDialogDoesNotReusePreviousScanTarget(t *testing.T) {
	dialog := uiFunctionBetween(t, "async function openAddProtocol(", "async function saveProtocolPresets(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');
let locale='ru';const BASE='';const window={__maskTarget:'stale.example'};
const modal=()=>{};
const fetch=async path=>({json:async()=>path.endsWith('/api/inbounds')?[]:{protocols:[]}});
`+dialog+`
(async()=>{
 await openAddProtocol('selected.example.com');
 assert.equal(window.__maskTarget,'selected.example.com','selected target must be scoped to this dialog');
 await openAddProtocol();
 assert.equal(window.__maskTarget,'','ordinary add must not reuse a previous scan target');
})().catch(error=>{console.error(error);process.exitCode=1;});
`)
}
func TestTelegramProxyCardOffersMissingBinaryInstall(t *testing.T) {
	renderer := uiFunctionBetween(t, "function tgRows(t){", "async function toggleTGProto(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');let locale='ru';
`+uiEscapingFunction(t)+"\n"+renderer+`
for(const lang of ['ru','en']){
 locale=lang;
 const html=tgRows({web:{enabled:false,running:false},version:'',binary_installed:false,
   install_available:true,pinned_tag:'3.5.17',update_available:false});
 assert.ok(html.includes('onclick="updateTelemt()"'),'missing binary must be installable without reinstalling the panel');
 assert.ok(html.includes(lang==='en'?'Install telemt':'Установить telemt'));
}
`)
}
func TestTelegramProxyCardEscapesComponentVersion(t *testing.T) {
	renderer := uiFunctionBetween(t, "function tgRows(t){", "async function toggleTGProto(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');let locale='ru';
`+uiEscapingFunction(t)+"\n"+renderer+`
const hostile='<img src=x onerror=alert(1)>';
const html=tgRows({web:{enabled:false},version:hostile,latest:hostile,update_available:true});
assert.ok(!html.includes('<img '),'component version became executable HTML');
assert.ok(html.includes('&lt;img '));
`)
}

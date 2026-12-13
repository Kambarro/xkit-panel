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

func TestRestoreReportTreatsArchiveMetadataAsText(t *testing.T) {
	escape := uiEscapingFunction(t)
	renderer := uiFunctionBetween(t, "function showRestoreReport(", "async function confirmRestore(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');
let locale='ru', html='';
const modal=value=>{html=value;};
`+escape+"\n"+renderer+`
const hostile='<img src=x onerror=alert(1)>';
for(const lang of ['ru','en']){
 locale=lang;
 showRestoreReport({has_db:true,archive_domain:hostile,archive_version:hostile,
   clients:hostile,nodes:hostile,warnings:[hostile],transfers:[hostile],
   archive_path:"token'\" onclick=\"alert(1)"}, hostile+'.tar.gz');
 assert.ok(!html.includes('<img '), 'archive metadata became executable HTML');
 assert.ok(html.includes('&lt;img '), 'archive metadata must remain visible as escaped text');
 assert.ok(!html.includes('onclick="alert(1)'), 'archive token escaped into an event handler');
}
`)
}
func TestRestorePollReportsFailureWithoutReloading(t *testing.T) {
	poll := uiFunctionBetween(t, "async function pollRestoreStatus(", "// ===== WEBHOOK")
	runUIJavaScript(t, `const assert=require('node:assert/strict');
let locale='ru', status='error', timerCount=0, reloadCount=0;
const BASE='';
const messages=[];
const fetch=async()=>({ok:true,json:async()=>({state:status,error:'fixture restore failure'})});
const toast=(message,ok)=>messages.push({message,ok});
const setTimeout=()=>{timerCount++;};
const location={reload:()=>{reloadCount++;}};
`+poll+`
(async()=>{
 for(const state of ['error','failed']){
  status=state;messages.length=0;timerCount=0;reloadCount=0;
  await pollRestoreStatus();
  assert.equal(messages.length,1,'restore failure must be visible');
  assert.equal(messages[0].ok,false);
  assert.ok(messages[0].message.includes('fixture restore failure'));
  assert.equal(timerCount,0,'a failed restore is terminal, do not loop/reload');
  assert.equal(reloadCount,0);
 }
})().catch(error=>{console.error(error);process.exitCode=1;});
`)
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

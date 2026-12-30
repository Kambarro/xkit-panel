package main

import (
	"strings"
	"testing"
)

func TestGuideUpdateProtection(t *testing.T) {
	page := nodeControlsHTML(t)
	for _, name := range []string{"auto-rollback-toggle", "rollback-timeout", "saveRollbackTimeout", "loadAutoRollbackSettings", "saveAutoRollback"} {
		if strings.Contains(page, name) {
			t.Errorf("obsolete rollback control: %s", name)
		}
	}
	for _, name := range []string{`id="rollback-result"`, `id="rollback-check-btn"`, `data-guide="rollback-time"`, "90 секунд", "90 seconds"} {
		if !strings.Contains(page, name) {
			t.Errorf("missing update information: %s", name)
		}
	}
	// An HTTP error with a plausible body is not a successful installation.
	runUIJavaScript(t, uiFunctionBetween(t, "async function checkPanelUpdateResult(", "// basic: обновление")+uiFunctionBetween(t, "function updateStepText(", "function rememberUpdate(")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',tr=(ru,en)=>en;
 const result={append(){}},btn={querySelector:()=>({})},document={getElementById:id=>id==='rollback-result'?result:btn,createElement:()=>({})};
 let status=503,fetch=async()=>Response.json({status:'applied',version:'9.8.7'},{status});
 (async()=>{
  await checkPanelUpdateResult();assert.ok(result.textContent);assert.ok(!result.textContent.includes('9.8.7'));
  status=200;await checkPanelUpdateResult();assert.ok(result.textContent.includes('9.8.7'));assert.equal(btn.disabled,false);
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestGuideClientSuggestion(t *testing.T) {
	page := nodeControlsHTML(t)
	for _, label := range []string{"Рекомендуемое значение", "Recommended value"} {
		if !strings.Contains(page, label) {
			t.Errorf("missing MTU label: %s", label)
		}
	}
	runUIJavaScript(t, uiFunctionBetween(t, "async function probeClientMTU(", "async function saveClientMTU(")+uiFunctionBetween(t, "async function clientData(", "async function genClaimLink(")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',tr=(ru,en)=>en;
 let input={isConnected:true,value:'1280'},msg={isConnected:true,style:{}},document={getElementById:id=>id==='cl-mtu'?input:msg};
 const replies=[],fetch=async url=>{assert.equal(url,'/api/clients/mtu-probe');return replies.shift()};
 const reply=val=>Response.json({ok:true,email:'example',recommended:val});
 (async()=>{
  replies.push(reply(1200));await probeClientMTU('example');assert.equal(Number(input.value),1200);
  assert.match(msg.textContent,/not measured/i);
  replies.push(reply(1190));let task=probeClientMTU('example');input.value='1250';await task;assert.equal(input.value,'1250');
  replies.push(reply(1190));task=probeClientMTU('example');input.isConnected=false;input={value:'1270',isConnected:true};await task;assert.equal(input.value,'1270');
  replies.push(reply(1200));task=probeClientMTU('example');input.suggesting=false;await task;assert.equal(input.value,'1270');
  replies.push(reply(999));await probeClientMTU('example');assert.equal(input.value,'1270');
  replies.push(Response.json({ok:true,email:'example',recommended:1200},{status:500}));await probeClientMTU('example');assert.equal(input.value,'1270');
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

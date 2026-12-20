package main

import (
	"os"
	"strings"
	"testing"
)

func TestInstallRecoveryOrder(t *testing.T) {
	b, e := os.ReadFile("../../install.sh")
	if e != nil {
		t.Fatal(e)
	}
	s := string(b)
	start := strings.Index(s, `systemctl restart xkit-panel`)
	apply := strings.Index(s, `restore "$RESTORE_ARCHIVE"`)
	if start < 0 || apply < start || !strings.Contains(s[start:apply], `CREDS_READY`) {
		t.Fatal("restore before bootstrap")
	}
	if !strings.Contains(s[apply:apply+400], "exit 1") {
		t.Fatal("restore failure ignored")
	}
	if strings.Count(s, "client_max_body_size 129m;") != 2 {
		t.Fatal("nginx upload limit")
	}
}
func TestSetupRecoveryActions(t *testing.T) {
	js := uiFunctionBetween(t, "async function checkSetup()", "async function openWizard(")
	runUIJavaScript(t, js+`
 const assert=require('node:assert/strict');let locale='ru',BASE='',html='',btn={},choice='',s={};
 const document={getElementById:()=>btn},modal=h=>html=h,openWizard=()=>choice='clean',openRestoreUpload=()=>choice='restore',fetch=async()=>({json:async()=>s});
 (async()=>{for(const lang of ['ru','en']){locale=lang;html='';s={established:true};await checkSetup();assert.equal(html,'');s={};await checkSetup();assert.ok(html.includes('setup-clean'));btn.onclick();assert.equal(choice,'clean');assert.ok(html.includes('onclick="openRestoreUpload()"'));}})().catch(e=>{console.error(e);process.exit(1)})`)
}
func TestSetupRecoveryChoice(t *testing.T) {
	b, e := os.ReadFile("web/index.html")
	if e != nil {
		t.Fatal(e)
	}
	s := string(b)
	i := strings.Index(s, "async function checkSetup()")
	j := strings.Index(s, "async function openWizard(")
	if i < 0 || j < i || !strings.Contains(s[i:j], "openRestoreUpload()") || !strings.Contains(s[i:j], "openWizard(") {
		t.Fatal("missing recovery choice")
	}
	for _, k := range []string{"d.rules", "d.protocols", "d.created"} {
		if !strings.Contains(s[strings.Index(s, "function showRestoreReport"):strings.Index(s, "async function confirmRestore")], k) {
			t.Fatal(k)
		}
	}
}

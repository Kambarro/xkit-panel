package main

import (
	"bytes"
	"html/template"
	"os/exec"
	"strings"
	"testing"
)

func TestNeonSetupPassword(t *testing.T) {
	tmpl := template.Must(template.ParseFS(webFS, "web/setup-password.html"))
	for _, lang := range []string{"ru", "en"} {
		var b bytes.Buffer
		if err := tmpl.Execute(&b, map[string]string{"Locale": lang, "AdminLogin": "admin", "Base": "/test"}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`class="signature"`, `for="p1"`, `for="p2"`, `role="alert"`, `aria-live="polite"`, `value="admin"`, `applyLocale();`} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s: missing %s", lang, want)
			}
		}
	}
}

func TestNeonSetupWizard(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("JavaScript runtime not installed")
	}
	src, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(src), "let wizStep=0;")
	body, _, end := strings.Cut(rest, "function wizPick(")
	if !ok || !end {
		t.Fatal("missing wizard")
	}
	js := "let wizStep=0;" + body + `
 const assert=require('node:assert/strict'), BASE='';
 let locale,html;
 const modal=s=>html=s, document={getElementById:()=>({})};
 const escHtml=String;
 const fetch=async path=>({ok:true,json:async()=>{
   if(path==='/api/wizard/subscription?revision=7')return {step:3,revision:7,all_ok:true,subscription_url:'https://test.invalid/sub/demo',subscription_qr:'data:image/png;base64,AAAA',links:['demo:one']};
   if(path.endsWith('/checklist'))return {step:2,revision:wizRevision,all_ok:true,ip_only:true};
   return {protocols:['reality','xhttp','hysteria2','amnezia','ws-tls'].map(id=>({id,available:true}))};
 }});
 (async()=>{
   for(locale of ['ru','en']){
     await checkSetup();
     assert.match(html,/class="wiz-shell"/);
     assert.match(html,/openRestoreUpload\(\)/);
     assert.ok(html.includes(locale==='ru'?'Чистая установка':'New installation'));
     wizRevision=7;
     for(wizStep of [1,2,3]){
       await renderWizard({});
       assert.match(html,/class="wiz-shell"/);
       assert.equal(html.match(/aria-current="step"/g)?.length,1);
       assert.ok(html.includes(['','value="reality" checked','id="wiz-ip"','wizFinish()'][wizStep]));
       if(wizStep===1){assert.equal((html.match(/name="proto"/g)||[]).length,4);assert.ok(!html.includes('ws-tls'));}
       if(wizStep===2){assert.ok(!html.includes('wiz-qr'));assert.ok(html.includes(locale==='ru'?'Применить и подключиться':'Apply and connect'));}
       if(wizStep===3){
         assert.ok(html.includes('https://test.invalid/sub/demo'));
         assert.ok(html.includes('src="data:image/png;base64,AAAA"'));
         assert.ok(!html.includes('/api/qr?'));
         assert.ok(!html.includes(encodeURIComponent('demo:one')));
         assert.equal((html.match(/data-install/g)||[]).length,6);
       }
     }
   }
 })();`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestProtocolMemoryEstimateInBothDialogs(t *testing.T) {
	wizard := uiFunctionBetween(t, "let wizStep=0;", "function wizPick(")
	dialog := uiFunctionBetween(t, "async function openAddProtocol(", "async function saveProtocolPresets(")
	runUIJavaScript(t, wizard+dialog+`
const assert = require('node:assert/strict');
const BASE='', window={}, document={getElementById:()=>({})};
let locale, html;
const modal=s=>html=s;
const protocols=[{id:'hysteria2',available:true,ram_mb:0,light:false,cost_ru:'Нужен UDP',cost_en:'Requires UDP'},
                 {id:'amnezia',available:true,ram_mb:15,light:false}];
const fetch=async path=>({json:async()=>path.endsWith('/api/inbounds')?[]:{protocols}});
(async()=>{
  wizStep=1;
  for(locale of ['ru','en']){
    for(const render of [renderWizard,openAddProtocol]){
      await render();
      assert.ok(!html.includes('+0 '));
      assert.ok(html.includes(locale==='ru'?'Нужен UDP':'Requires UDP'));
      assert.ok(html.includes(locale==='ru'?'+15 МБ RAM':'+15 MB RAM'));
    }
  }
})().catch(err=>{console.error(err);process.exitCode=1;});`)
}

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
 const fetch=async()=>({json:()=>({protocols:[{id:'one',recommended:true,available:true}]})});
 const clientFormHTML=async()=>'<input name="name">';
 (async()=>{
   for(locale of ['ru','en']){
     await checkSetup();
     assert.match(html,/class="wiz-shell"/);
     assert.match(html,/openRestoreUpload\(\)/);
     assert.ok(html.includes(locale==='ru'?'Чистая установка':'New installation'));
     for(wizStep of [1,2,3]){
       await renderWizard({});
       assert.match(html,/class="wiz-shell"/);
       assert.equal(html.match(/aria-current="step"/g)?.length,1);
       assert.ok(html.includes(['','value="one" checked','name="name"','wizFinish()'][wizStep]));
     }
   }
 })();`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

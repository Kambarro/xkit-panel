package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCompactClientActions(t *testing.T) {
	html := expertHTML(t)
	for _, fn := range []string{"clientCountryButton", "clientSettingsButton"} {
		if strings.Count(html, "${"+fn+"(c)}") != 2 {
			t.Fatalf("%s must be shared by card and table", fn)
		}
	}
	js := fnBody(html, "function clientCountryButton(", "const clientLabel=")
	cmd := exec.Command("node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(`const assert=require('node:assert/strict'),tr=ru=>ru,escHtml=String;` + js + `
 for(const country of ['', 'any','ANY','DE','nl','JP']){
  const b=clientCountryButton({email:'a@example.org',country});
  assert(b.includes('openClientCountry')&&b.includes('aria-label')&&!b.includes('ic-edit'));
  const auto=!country||country.toLowerCase()==='any';
  assert.equal(b.includes('#ic-globe'),auto);
  assert.equal(b.replace(/<[^>]+>/g,'').trim(),auto?'':country.toUpperCase());
 }
 const s=clientSettingsButton({email:'a@example.org'});
 assert(s.includes('openClientSettings')&&s.includes('Настройки')&&s.includes('#ic-settings'));
 `)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

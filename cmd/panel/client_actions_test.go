package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSharedActionTiles(t *testing.T) {
	html := expertHTML(t)
	for _, expected := range []string{`button.action-tile::before`, `button.action-tile.action-trash`, `actionTile('trash','deleteProtocol`, `actionTile('trash','deleteAWGPeer`, `actionTile('trash','deleteSquad`, `actionTile('settings','openNodeHub`, `actionTile('settings','openEditProtocol`} {
		if !strings.Contains(html, expected) {
			t.Errorf("missing shared action: %s", expected)
		}
	}
	for _, old := range []string{`#clients .client-tools .client-trash`, `#protocols-list button[onclick^="openEditProtocol"]`} {
		if strings.Contains(html, old) {
			t.Errorf("local override %s", old)
		}
	}
	for _, line := range strings.Split(html, "\n") {
		if strings.Contains(line, "onclick=\"delete") && strings.Contains(line, "✕") {
			t.Fatal("legacy delete cross")
		}
	}
}

func TestCompactClientActions(t *testing.T) {
	html := expertHTML(t)
	for _, fn := range []string{"clientCountryButton", "clientActions"} {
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
 const buttons=clientActions({email:'a@example.org'}).match(/<button .*?<\/button>/g);
 assert.equal(buttons.length,3);
 for(const [i,[handler,label,icon]] of [['openClientSettings','Настройки','settings'],['openSub','Подписка','link'],['deleteClient','Удалить','trash']].entries()){
  const b=buttons[i];assert(b.includes(handler+'(this.dataset.email)')&&b.includes('aria-label="'+label+'"')&&b.includes('#ic-'+icon));
  assert.equal(b.replace(/<[^>]+>/g,'').trim(),'');
 }
 `)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

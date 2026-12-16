package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestNeonActions(t *testing.T) {
	html := expertHTML(t)
	// loadDash reads the default period synchronously on the first visit.
	if i := strings.Index(html, "let resourcePeriod="); i < 0 || i > strings.Index(html, "applyLang();loadScreen('dash')") {
		t.Fatal("resource period is not initialized before dashboard startup")
	}
	for _, part := range []string{`id="directory-reverse"`, `d.master_expiry`, `role="status"`, `showModal()`, `aria-labelledby`, `sessionStorage.setItem(directoryKey`, `restoreDirectory()`} {
		if !strings.Contains(html, part) {
			t.Errorf("missing %s", part)
		}
	}
	if strings.Contains(html, "!confirm(") {
		t.Error("legacy confirm")
	}
}

func TestNeonDirection(t *testing.T) {
	html := expertHTML(t)
	js := fnBody(html, "function filterDirectory(){", "function indexDirectory(")
	script := `const values={'directory-search':{value:''},'directory-sort':{value:'name'},'directory-filter':{value:''},'directory-result':{},'directory-reverse':{checked:true}};
 const document={getElementById:k=>values[k]},locale='en',routeSnapshot=new Map(),directoryFacts=c=>c.name;
 const directory=['Amy','Cal','Bob'].map(name=>({name,views:[]}));
 const visited=[]; for(const c of directory)c.views={*[Symbol.iterator](){visited.push(c.name)}};
 ` + js + `
 filterDirectory();if(visited.join()!= 'Cal,Bob,Amy')throw Error(visited);
 values['directory-reverse'].checked=false;visited.length=0;filterDirectory();if(visited.join()!='Amy,Bob,Cal')throw Error(visited);`
	c := exec.Command("node", "--input-type=commonjs")
	c.Stdin = strings.NewReader(script)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

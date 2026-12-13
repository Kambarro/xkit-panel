package main

import (
	"strings"
	"testing"
)

func TestClientStatusUsesEnabledInTableAndCards(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "if(id==='clients')")
	end := strings.Index(html, "if(id==='nodes')")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("clients block not found")
	}
	block := html[start:end]
	if strings.Contains(block, "c.in_sub") {
		t.Fatal("client status must not use inbound-only in_sub field")
	}
	enabledClass := "${clientBarClass(c)}"
	if got := strings.Count(block, enabledClass); got != 2 {
		t.Fatalf("enabled status class appears %d times, want table+cards", got)
	}
}
func TestClientStatusStylesAgreeWithLiveUpdates(t *testing.T) {
	classifier := uiFunctionBetween(t, "function clientBarClass(", "let clientActivityTimer=")
	paint := uiFunctionBetween(t, "function setClientBar(", "function stopClientActivity(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');
`+classifier+paint+`
const known=['sbar','sbar-ok','sbar-warn','sbar-bad','sbar-off'];
for(const enabled of [false,true])for(const state of ['active','recent','idle','unknown',undefined]){
 const expected=clientBarClass({enabled,activity:{state}}).split(' ').sort();
 const classes=new Set(['sbar','sbar-ok','sbar-warn','sbar-bad','sbar-off','unrelated-class']);
 const row={classList:{remove:(...names)=>names.forEach(n=>classes.delete(n)),add:(...names)=>names.forEach(n=>classes.add(n))}};
 setClientBar(row,enabled,state);
 assert.deepEqual(known.filter(n=>classes.has(n)).sort(),expected,'live updates and initial render must agree');
 assert.ok(classes.has('unrelated-class'));
 if(!enabled)assert.ok(classes.has('sbar-off')&&classes.has('sbar-bad'),'disabled must not look active');
 else if(state==='active')assert.ok(classes.has('sbar-ok'));
 else if(state==='recent')assert.ok(classes.has('sbar-warn'));
 else assert.deepEqual(expected,['sbar']);
}
`)
}

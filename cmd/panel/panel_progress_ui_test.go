package main

import (
	"os"
	"os/exec"
	"testing"
)

func TestPanelProgressNumbers(t *testing.T) {
	js := extractPanelUpdateJS(t) + `
 const assert=require('node:assert/strict');
 const st={phase:'downloading',downloaded_bytes:27000000,total_bytes:45000000,bytes_per_sec:1500000,idle_seconds:0};
 assert.match(updateStepText([{name:'backup',state:'done',duration_ms:1200}],false),/Резервная копия.*1,2 с/);
 assert.match(updateStepText([{name:'start',state:'failed'}],true),/✗/);
 const first=downloadView(st,false);assert.equal(first.percent,60);assert.match(first.text,/12 с/);
 const stalled=downloadView({...st,idle_seconds:14},false);assert.match(stalled.text,/14 с/);assert(!stalled.text.includes('12 с'));
 assert.equal(downloadView({...st,total_bytes:0},true).percent,null);
 assert.equal(downloadView({...st,total_bytes:1},false).percent,null);
 assert.match(downloadView({...st,phase:'verifying'},false).text,/подписи/);
 assert(!downloadView({...st,bytes_per_sec:0},false).text.includes('Infinity'));
 `
	c := exec.Command("node", "-e", js)
	c.Env = os.Environ()
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

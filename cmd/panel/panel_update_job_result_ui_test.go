package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestPanelInstallUIWaitsForDurableWorkerResult(t *testing.T) {
	raw, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "async function installPanelUpdate(")
	end := strings.Index(source[start:], "async function runDoctor(")
	if start < 0 || end < 0 {
		t.Fatal("update UI function missing")
	}
	script := `const vm=require('vm');const assert=require('assert');
 const progress={style:{},textContent:''};let reloads=0,clock=0;
 const sandbox={BASE:'',Date:{now:()=>clock++*100000},setTimeout:f=>f(),document:{getElementById:id=>id==='panel-update-progress'?progress:{disabled:false}},location:{reload:()=>reloads++},panelUpdateShowError:e=>progress.textContent=String(e),fetch:async url=>({ok:true,json:async()=>url.endsWith('/install')?{ok:true,status:'installing',version:'1.0.0',job_id:'job-fixture'}:url.endsWith('/result')?{status:'failed',error:'fixture-worker-rejected',job_id:'job-fixture'}:{panel:'ok',version:'1.0.0'}})};
 vm.createContext(sandbox);vm.runInContext(` + strconv.Quote(source[start:start+end]) + `,sandbox);
 vm.runInContext('installPanelUpdate("1.0.0",false)',sandbox).then(()=>{assert.equal(reloads,0);assert.match(progress.textContent,/fixture-worker-rejected/);console.log('durable worker error visible; no false installed/reload');}).catch(e=>{console.error(e);process.exitCode=1;});`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("worker result UI contract: %v\n%s", err, out)
	}
}

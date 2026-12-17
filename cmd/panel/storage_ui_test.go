package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDiskStorageUI(t *testing.T) {
	html := nodeControlsHTML(t)
	_, rest, ok := strings.Cut(html, "function openMetrics(")
	body, _, end := strings.Cut(rest, "function setMetricsPeriod(")
	if !ok || !end {
		t.Fatal("missing metrics dialog")
	}
	js := `const assert=require('node:assert/strict');
let locale='en', expertMode=false, markup, period;
const tr=(a,b)=>locale==='en'?b:a, BASE='/panel', metricPeriods=[['7d','7 дней']], metricsPeriod='7d';
const toast=()=>{}, dashNum=String, modal=m=>markup=m, resourceName=String, setMetricsPeriod=(p,k)=>period=[p,k];
const controls={}, root={isConnected:true,querySelector:s=>controls[s]??={},querySelectorAll:()=>[]};
const document={getElementById:id=>root};
const settings={auto:false,keep:3,min_hours:48,interval_hours:6,warn_pct:80,critical_pct:90,soft_mb:500};
const entry={version:'2.0.2-dev.3',at:1700000000,status:'applied',bytes:1000000,reclaimable:1e6};
const data={total:10e9,used:6e9,reserved:1e9,available:3e9,jobs:1e6,temp:2e6,binaries:3e6,baseline:4e6,
 backups:5e6,database:6e6,logs:7e6,reclaimable:1e6,last_at:0,token:'private-preview',blocked:'',partial:false,settings,
 history:[entry,{...entry,version:'1.9.5',protected:true,reclaimable:0},{...entry,version:'1.9.4',archived:true,reclaimable:0},{version:'<script>',status:'sensitive'}]};
const calls=[];
async function fetch(url,opt={}){assert.equal(url,BASE+'/api/storage');calls.push(opt);return {ok:true,json:async()=>data}}
function openMetrics(` + body + `
(async()=>{
 await openMetrics('cpu');assert.equal(calls.length,0);
 await openMetrics('disk');assert.deepEqual(period,['7d','disk']);assert.match(markup,/mt-body/);
 assert.equal(calls.length,1);
 for(const label of ['6 GB','1 GB','3 GB','10 GB','2.0.2-dev.3','Protected','Archive cleared','2023','7 MB'])assert.ok(root.innerHTML.includes(label),label);
 assert.doesNotMatch(root.innerHTML,/private-preview|<script>|sensitive|undefined|NaN/);
 locale='ru';await openMetrics('disk');assert.match(root.innerHTML,/Резерв/);
 assert.match(markup,/id="disk-storage"/);
 const clean=controls['#storage-clean'];
 let preview,confirm=false;global.askPanel=async msg=>{preview=msg;return confirm};
 await clean.onclick();assert.match(preview,/2.0.2-dev.3/);assert.doesNotMatch(preview,/1\.9|private-preview/);
 assert.equal(calls.length,2);confirm=true;await clean.onclick();
 assert.equal(calls[2].method,'POST');assert.deepEqual(JSON.parse(calls[2].body),{action:'clean',token:data.token});
 for(const change of [{blocked:'/sensitive/path'},{partial:true},{token:''},{reclaimable:0},{history:[]}]){
   renderStorage(root,{...data,...change});assert.match(root.innerHTML,/id="storage-clean"[^>]*disabled/);assert.doesNotMatch(root.innerHTML,/sensitive/);
 }
 assert.doesNotMatch(root.innerHTML,/name="keep"/);
 expertMode=true;renderStorage(root,data);
 assert.match(root.innerHTML,/name="keep"/);
 const form=controls['#storage-settings'];form.elements={auto:{checked:true}};
 for(const [k,v] of Object.entries(settings))if(k!=='auto')form.elements[k]={valueAsNumber:v};
 const submit=()=>form.onsubmit({preventDefault(){}});
 form.elements.keep.valueAsNumber=1;await submit();assert.equal(calls.length,3);
 form.elements.keep.valueAsNumber=4;form.elements.warn_pct.valueAsNumber=90;await submit();assert.equal(calls.length,3);
 form.elements.warn_pct.valueAsNumber=80;await submit();
 assert.deepEqual(JSON.parse(calls[3].body),{action:'configure',settings:{...settings,auto:true,keep:4}});
 renderStorage(root,{...data,history:[{...entry,protected:true}]});await clean.onclick();assert.match(preview,/архив защищён/);
 locale='en';renderStorage(root,{...data,blocked:'Идёт обновление или восстановление'});
 assert.ok(root.innerHTML.includes('Update or restore in progress'));
 assert.doesNotMatch(root.innerHTML,/name="auto" checked/);
 renderStorage(root,{...data,settings:{...settings,auto:true},last_at:entry.at,last_bytes:8e6});
 assert.match(root.innerHTML,/name="auto" checked/);assert.match(root.innerHTML,/8 MB/);
 fetch=async()=>({ok:false});await openMetrics('disk');assert.match(root.innerHTML,/Storage data unavailable/);
})().catch(err=>{console.error(err);process.exitCode=1});`
	cmd := exec.Command("node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(js)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestResourceCharts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("JavaScript runtime not installed")
	}
	src, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(src)
	for _, key := range []string{`openMetrics('disk')`, `id="resource-charts"`, `id="resource-period"`} {
		if !strings.Contains(html, key) {
			t.Errorf("missing %s", key)
		}
	}
	var js string
	for _, name := range []string{"smoothPath", "metricValue", "metricLabel", "resourceChart", "bindMetricCursor"} {
		start := "function " + name + "("
		_, rest, ok := strings.Cut(html, start)
		body, _, end := strings.Cut(rest, "\n}")
		if !ok || !end {
			t.Fatalf("missing %s", name)
		}
		js += start + body + "\n}\n"
	}
	js += `
 const tr=(ru,en)=>en,dashDate=String,dashNum=String,resourceName=String;
 const d={since:100,until:400,graph:[{ts:100,cpu_pct:12,ram_mb:50,disk_used_gb:null}],cpu_max:12,cpu_avg:12,ram_max_mb:50,ram_avg_mb:50,ram_total_mb:100,samples:1};
 for(const kind of ['cpu','ram'])if(!resourceChart(d,kind).includes('<circle'))throw Error(kind);
 if(resourceChart(d,'disk').includes('<svg'))throw Error('fabricated history');
 Object.assign(d,{disk_graph:[{ts:395,disk_used_gb:0},{ts:400,disk_used_gb:4}],disk_avg_gb:2,disk_max_gb:4,disk_total_gb:10,disk_samples:2});
 const chart=resourceChart(d,'disk');
 if(!resourceChart({...d,since:d.until-2592000},'disk').includes('<circle'))throw Error('short series invisible over 30 days');
 if(!chart.includes('4 GB')||!chart.includes('M314.67,')||/NaN|undefined/.test(chart))throw Error(chart);
 const tip={style:{},offsetWidth:50},guide={style:{},firstElementChild:{style:{}}};
 const el={clientWidth:320,querySelector:s=>s==='output'?tip:guide};
 bindMetricCursor(el,d.disk_graph,'disk',d);
 el.onkeydown({key:'ArrowRight',preventDefault(){}});
 if(!tip.textContent.includes('4 GB')||guide.style.left!=='320px')throw Error(tip.textContent);`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

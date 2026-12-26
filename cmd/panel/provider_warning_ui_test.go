package main

import "testing"

func TestProviderDashboardThreshold(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function providerBudget(", "let lastDoctor=")+`
 const assert=require('node:assert/strict'),tr=s=>s,fmtBytes=n=>[n,'bytes'];
 const b={limit_gb:100,used_bytes:85*1073741824,threshold:97,default_warning_pct:90,warning_pct:0};
 assert.match(providerBudget(b),/--muted/);b.warning_pct=85;assert.match(providerBudget(b),/--warn/);
 b.default_warning_pct=84;b.warning_pct=92;assert.match(providerBudget(b),/--muted/);
 b.threshold=85;assert.match(providerBudget(b),/--bad/);
 const large={threshold:97,limit_gb:10000000,used_bytes:9663676415999999,warning_pct:90,warning_reached:false};
 assert.match(providerBudget(large),/--muted/);large.warning_reached=true;assert.match(providerBudget(large),/--warn/);`)
}

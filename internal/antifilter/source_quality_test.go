package antifilter

import (
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceQualityAbruptChange(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	entry := &geodata.GeoSite{Code: "RU-BLOCKED"}
	for _, name := range strings.Fields("a b c d e f g h i j") {
		entry.Domain = append(entry.Domain, &geodata.Domain{Type: geodata.Domain_Domain, Value: name + ".example"})
	}
	data, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{entry}})
	if err != nil {
		t.Fatal(err)
	}
	e.geosite.body = string(data)
	old, err := e.m.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cache := e.m.cachePath("subnet")
	before := fileDigest(cache)
	e.geosite.body = string(testGeositeDat(t))
	e.geosite.etag = `"tiny"`
	for _, body := range []string{genLines(12, "192.0.2"), genLines(68, "192.0.2") + "128.0.0.0/1\n"} {
		e.srcs["subnet"].body = body
		e.srcs["subnet"].etag = `"suspect"`
		next, err := e.m.RefreshNow(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(next.Error, "subnet") || !strings.Contains(next.Error, "geosite") || next.Domains != old.Domains || next.DatFile != old.DatFile || fileDigest(cache) != before || !e.m.Ready() {
			t.Errorf("abrupt change accepted: errors=%q domains=%d slot=%s", next.Error, next.Domains, next.DatFile)
		}
	}
	e.srcs["subnet"].body = genLines(70, "192.0.2")
	e.geosite.body = string(data)
	next, err := e.m.RefreshNow(ctx)
	if err != nil || next.Error != "" || next.DatFile == old.DatFile {
		t.Fatalf("valid retry failed: %v %s", err, next.Error)
	}
}
func TestSourceQualityPreservesSnapshot(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	old, err := e.m.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := e.m.cachePath("subnet")
	geo := filepath.Join(e.asset, GeositeFile)
	oldIP, oldGeo := fileDigest(path), fileDigest(geo)
	// Nominal line count passes, but both spellings describe the same prefix.
	e.srcs["subnet"].body = strings.Repeat("192.0.2.0/24\n192.0.2.15/24\n", 35)
	e.srcs["subnet"].etag = `"padded"`
	next, err := e.m.RefreshNow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(next.Error, "subnet") || next.ETags["subnet"] != old.ETags["subnet"] || fileDigest(path) != oldIP || next.Digests["dat"] != old.Digests["dat"] {
		t.Error("padded input replaced verified source")
	}
	e.srcs["subnet"].body = genLines(69, "10.0.0")
	e.srcs["subnet"].etag = old.ETags["subnet"]
	for _, d := range []*geodata.Domain{{Type: geodata.Domain_Full, Value: "one.example"}, {Type: geodata.Domain_Domain, Value: ""}, {Type: geodata.Domain_Domain, Value: "ok.example\nother.example"}} {
		data, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "RU-BLOCKED", Domain: []*geodata.Domain{d}}}})
		if err != nil {
			t.Fatal(err)
		}
		e.geosite.body = string(data)
		e.geosite.etag = `"broken"`
		next, err = e.m.RefreshNow(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ds, readErr := e.m.BlockedDomains()
		if !strings.Contains(next.Error, "geosite") || fileDigest(geo) != oldGeo || next.ETags["geosite"] != old.ETags["geosite"] || readErr != nil || len(ds) != 1 || ds[0] != "youtube.com" || !e.m.Ready() {
			t.Errorf("unusable GeoSite published: %q, err=%v", ds, readErr)
		}
	}
	e.geosite.body = string(testGeositeDat(t))
	e.geosite.etag = `"recovered"`
	e.srcs["subnet"].body = genLines(69, "192.0.2")
	e.srcs["subnet"].etag = `"valid"`
	next, err = e.m.RefreshNow(ctx)
	if err != nil || next.Error != "" || next.Digests["dat"] == old.Digests["dat"] {
		t.Fatalf("recovery failed %v %s", err, next.Error)
	}
}

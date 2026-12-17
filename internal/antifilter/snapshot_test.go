package antifilter

import (
	"bytes"
	"fmt"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotInvalidState(t *testing.T) {
	e := newTestEnv(t)
	for _, raw := range []string{`{`, `null`, `{"dat_file":"../other.dat"}`} {
		if err := e.st.SetSetting("antifilter_state", raw); err != nil {
			t.Fatal(err)
		}
		if _, err := e.m.RefreshNow(t.Context()); err == nil || e.srcs["ipresolve"].hits.Load() != 0 || e.st.GetSetting("antifilter_state", "") != raw {
			t.Fatal("invalid manifest published")
		}
	}
}
func TestSnapshotFallbackCommitFailure(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	old, err := e.m.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.asset, old.DatFile)
	before := fileDigest(path)
	e.m.Now = func() time.Time { return time.Unix(old.LastFetch+25*3600, 0) }
	e.srcs["community"].status.Store(500)
	e.srcs["subnet"].body = genLines(69, "192.0.2")
	e.srcs["subnet"].etag = `"sn2"`
	_, err = e.st.DB().Exec(`CREATE TRIGGER reject_snapshot BEFORE UPDATE ON settings WHEN NEW.key='antifilter_state' BEGIN SELECT RAISE(FAIL,'snapshot refused'); END`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.m.RefreshNow(ctx); err == nil {
		t.Fatal("expected refusal")
	}
	if fileDigest(path) != before {
		t.Fatal("two swaps overwrote active slot")
	}
}
func TestSnapshotStateFailure(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	old, err := e.m.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := e.m.revision
	_, err = e.st.DB().Exec(`CREATE TRIGGER reject_snapshot BEFORE UPDATE ON settings WHEN NEW.key='antifilter_state' BEGIN SELECT RAISE(FAIL,'snapshot refused'); END`)
	if err != nil {
		t.Fatal(err)
	}
	e.geosite.body = string(bytes.ReplaceAll(testGeositeDat(t), []byte("youtube.com"), []byte("example.org")))
	e.geosite.etag = `"gs2"`
	e.srcs["subnet"].body = genLines(69, "192.0.2")
	e.srcs["subnet"].etag = `"sn2"`
	got, err := e.m.RefreshNow(ctx)
	if err == nil || got.DatFile != old.DatFile || e.m.revision != rev {
		t.Errorf("uncommitted revision exposed: %s %v", got.DatFile, err)
	}
	ds, err := e.m.BlockedDomains()
	if err != nil || len(ds) != 1 || ds[0] != "youtube.com" {
		t.Errorf("uncommitted domains %v %v", ds, err)
	}
	if e.m.ActiveDatFile() != old.DatFile {
		t.Error("uncommitted IPs")
	}
	if func() bool {
		b, err := readAsset(e.m.cachePath("subnet"))
		return err != nil || digest(b) != old.Digests["subnet"]
	}() {
		t.Error("lost committed subnet cache")
	}
}
func TestSnapshotInitialCommitFailure(t *testing.T) {
	e := newTestEnv(t)
	_, err := e.st.DB().Exec(`CREATE TRIGGER reject_initial BEFORE INSERT ON settings WHEN NEW.key='antifilter_state' BEGIN SELECT RAISE(FAIL,'snapshot refused'); END`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.m.Refresh(t.Context()); err == nil {
		t.Fatal("expected commit error")
	}
	for _, path := range []string{e.m.cachePath("subnet"), filepath.Join(e.asset, GeositeFile)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("uncommitted file %s", path)
		}
	}
}
func TestSnapshotRejectBroadInput(t *testing.T) {
	if _, err := readLimited(bytes.NewReader([]byte("12345")), 4); err == nil {
		t.Fatal("oversize")
	}
	for _, s := range []string{"0.0.0.0/0", "::/0", "fe80::1%lo", "::ffff:192.0.2.1/120"} {
		if _, err := ParseCIDRLines([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	for _, bits := range []uint32{0, 33} {
		b, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: FallbackCode, Cidr: []*geodata.CIDR{{Ip: []byte{1, 2, 3, 4}, Prefix: bits}}}}})
		if _, err := ParseDatPrefixes(b, FallbackCode); err == nil {
			t.Errorf("accepted /%d", bits)
		}
	}
}
func TestSnapshotIntegrity(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	first, err := e.m.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	geo := filepath.Join(e.asset, GeositeFile)
	ip := filepath.Join(e.asset, first.DatFile)
	cache := e.m.cachePath("subnet")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(path string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		must(err)
		if !bytes.Equal(got, want) {
			t.Errorf("%s wrong content", filepath.Base(path))
		}
	}
	saved, err := os.ReadFile(ip)
	must(err)
	must(WriteAtomic(geo, bytes.ReplaceAll(testGeositeDat(t), []byte("youtube.com"), []byte("example.org"))))
	must(WriteAtomic(cache, []byte(genLines(69, "192.0.2"))))
	must(WriteAtomic(ip, []byte("corrupt")))
	if e.m.Ready() {
		t.Error("corrupt assets reported ready")
	}
	if _, e := e.m.BlockedDomains(); e == nil {
		t.Error("tampered valid protobuf served")
	}
	second, err := e.m.RefreshNow(ctx)
	must(err)
	check(geo, testGeositeDat(t))
	check(cache, []byte(e.srcs["subnet"].body))
	check(filepath.Join(e.asset, second.DatFile), saved)
	before, err := os.Stat(geo)
	must(err)
	e.geosite.etag = `"same-body"`
	e.srcs["subnet"].etag = `"same-subnet"`
	e.m.Now = func() time.Time { return time.Unix(second.UpdatedAt+60, 0) }
	third, err := e.m.RefreshNow(ctx)
	must(err)
	after, err := os.Stat(geo)
	must(err)
	if !os.SameFile(before, after) || third.UpdatedAt != second.UpdatedAt || third.GeositeAt != second.GeositeAt {
		t.Error("identical data republished")
	}
	if third.ETags["geosite"] != e.geosite.etag || third.ETags["subnet"] != e.srcs["subnet"].etag {
		t.Error("validators not refreshed")
	}
}
func TestDomainSnapshotIsolation(t *testing.T) {
	e := newTestEnv(t)
	path := filepath.Join(e.asset, GeositeFile)
	data := testGeositeDat(t)
	for _, name := range []string{"youtube.com", "example.org"} {
		if err := WriteAtomic(path, bytes.ReplaceAll(data, []byte("youtube.com"), []byte(name))); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			d, err := e.m.BlockedDomains()
			if err != nil || len(d) != 1 || d[0] != name {
				t.Fatal(d, err)
			}
			d[0] = "mutated"
		}
	}
	if err := WriteAtomic(path, []byte("bad")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.BlockedDomains(); err == nil {
		t.Error("stale result")
	}
}
func BenchmarkSubscriptionDomains(b *testing.B) {
	m := &Manager{AssetDir: b.TempDir()}
	entry := &geodata.GeoSite{Code: "RU-BLOCKED"}
	for i := 0; i < 20000; i++ {
		entry.Domain = append(entry.Domain, &geodata.Domain{Type: geodata.Domain_Domain, Value: fmt.Sprintf("d%d.example", i)})
	}
	data, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{entry}})
	if err != nil {
		b.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(m.AssetDir, GeositeFile), data); err != nil {
		b.Fatal(err)
	}
	if _, err := m.BlockedDomains(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ds, err := m.BlockedDomains()
		if err != nil || len(ds) != 20000 {
			b.Fatal(err)
		}
	}
}

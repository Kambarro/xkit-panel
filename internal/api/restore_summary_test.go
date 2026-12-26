package api

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRestoreAnalyzeArchiveSummary(t *testing.T) {
	t.Cleanup(resetRestoreState)
	srv := NewServer(testStoreAPI(t), nil, "1", "live.example")
	db := makeArchiveDB(t, "fixture")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`INSERT INTO inbounds(tag,protocol,port) VALUES ('ws','vless',1010),('grpc','vless',1011),(?,'vless',1012)`, dispatcherTag); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("always_rules", `{"block_categories":["geosite:youtube","geoip:telegram"],"block_domains":["a.test"],"block_ips":["192.0.2.1"],"block_torrent":true,"proxy_domains":["b.test"],"direct_domains":["c.test"],"proxy_ips":["192.0.2.2"],"direct_ips":["192.0.2.3"],"proxy_categories":["geosite:google"],"direct_categories":["geoip:ru"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	rec, got := postAnalyze(t, srv, buildRestoreArchiveBytes(t, db, "1", "archive.example"), "backup.tar.gz")
	if rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	for k, want := range map[string]any{"protocols": float64(2), "rules": float64(11), "created": "2026-12-01T00:00:00Z", "archive_domain": "archive.example", "domain_match": false} {
		if got[k] != want {
			t.Errorf("%s=%v, want %v", k, got[k], want)
		}
	}
	if got["nodes"] != float64(0) {
		t.Fatalf("expected a solo archive, got nodes=%v", got["nodes"])
	}
	for _, file := range []string{"known_hosts", "node_key"} {
		if strings.Contains(fmt.Sprint(got["warnings"]), file) {
			t.Errorf("unexpected SSH warning for solo archive: %s", file)
		}
	}
	for _, file := range []string{"config.json", "tunnel.env"} {
		if !strings.Contains(fmt.Sprint(got["warnings"]), file) {
			t.Errorf("no warning for %s", file)
		}
	}
}

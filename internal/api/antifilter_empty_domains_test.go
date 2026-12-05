package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	"github.com/kambarro/xkit-panel/internal/antifilter"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAntifilterSubscriptionRulesEmptyDomains(t *testing.T) {
	st := testStoreAPI(t)
	st.SetSetting("routing_mode", "antifilter")
	if err := st.SetAntifilterState(store.AntifilterState{
		PrefixCount: 89066,
		DatFile:     antifilter.DatFileA,
	}); err != nil {
		t.Fatal(err)
	}
	assetDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetDir, antifilter.DatFileA), []byte("nonempty-ip-dat"), 0600); err != nil {
		t.Fatal(err)
	}
	geosite := &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "RU-BLOCKED"}}}
	data, err := proto.Marshal(geosite)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, antifilter.GeositeFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	mgr := antifilter.NewManager(st, t.TempDir(), assetDir)
	if !mgr.Ready() {
		t.Fatal("fixture must be ready with IP list and empty domain list")
	}
	srv := NewServer(st, nil, "test", "vpn.example.com")
	srv.SetAntifilterManager(mgr)
	if rules := srv.AntifilterSubscriptionRules(true); rules != nil {
		t.Fatalf("empty domain list must fall back to default subscription, got %+v", rules)
	}
}

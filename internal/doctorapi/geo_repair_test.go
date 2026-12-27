package doctorapi

import (
	"context"
	"errors"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"
)

func TestDoctorGeoOnlyMissing(t *testing.T) {
	dir := t.TempDir()
	peer := filepath.Join(dir, "geosite.dat")
	if os.WriteFile(peer, []byte("owner"), 0600) != nil {
		t.Fatal("fixture")
	}
	ctx := t.Context()
	dst := filepath.Join(dir, "geoip.dat")
	get := func(_ context.Context, name string) ([]byte, error) {
		if name != "geoip.dat" {
			t.Fatal("existing data touched")
		}
		return []byte("<html>"), nil
	}
	if restoreGeo(ctx, dir, get) == nil {
		t.Fatal("HTML published")
	}
	if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("changed")
	}
	data, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "RU", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}})
	if err := restoreGeo(ctx, dir, func(context.Context, string) ([]byte, error) { return data, nil }); err != nil {
		t.Fatal(err)
	}
	if d, e := os.ReadFile(peer); e != nil || string(d) != "owner" {
		t.Fatal("overwrote peer")
	}
	if d, e := os.ReadFile(dst); e != nil || string(d) != string(data) {
		t.Fatal("wrong data")
	}
}

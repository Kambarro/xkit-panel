package realityanchor

// Тесты починки якоря: создание отсутствующего inbound, откат enabled при
// ошибке поднятия в Xray, запрет работы без xray-хуков.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

const testTag = "vless-reality"

func newAPI(t *testing.T, addErr error) (*API, *store.Store, *bool) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ra.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	added := false
	api := New(Deps{
		Store:  st,
		Tag:    testTag,
		Domain: func() string { return "panel.example.com" },
		// конфига нет → должен быть создан новый якорь
		ConfigPath: func() string { return filepath.Join(t.TempDir(), "absent.json") },
		AddInbound: func(ctx context.Context, inboundJSON string) error {
			if addErr != nil {
				return addErr
			}
			added = true
			return nil
		},
		InboundExists:    func(ctx context.Context, tag string) bool { return false },
		BuildInboundJSON: func(ib store.Inbound) string { return `{"tag":"` + ib.Tag + `"}` },
		AddClients:       func(r *http.Request, ib store.Inbound) {},
		SyncFirewall:     func() {},
		GenKeys:          func() (string, string, error) { return "privkey", "pubkey", nil },
	})
	return api, st, &added
}

func TestFixCreatesAnchorAndAddsToXray(t *testing.T) {
	api, st, added := newAPI(t, nil)
	if err := api.Fix(httptest.NewRequest(http.MethodPost, "/api/doctor/fix", nil)); err != nil {
		t.Fatalf("Fix: %v", err)
	}
	if !*added {
		t.Fatal("AddInbound не вызван")
	}
	ib, err := st.GetInbound(testTag)
	if err != nil || ib == nil {
		t.Fatalf("якорь не сохранён: %v %v", ib, err)
	}
	if !ib.Enabled || !ib.InSub || ib.Port != 443 || ib.Security != "reality" {
		t.Fatalf("некорректный якорь: %+v", ib)
	}
	if ib.Settings == "" || ib.Stream == "" {
		t.Fatal("settings/stream не заполнены")
	}
}

func TestFixRollsBackEnabledOnAddInboundError(t *testing.T) {
	api, st, _ := newAPI(t, errors.New("rpc error"))
	if err := api.Fix(httptest.NewRequest(http.MethodPost, "/api/doctor/fix", nil)); err == nil {
		t.Fatal("ожидалась ошибка поднятия в Xray")
	}
	ib, err := st.GetInbound(testTag)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if ib != nil && ib.Enabled {
		t.Fatalf("enabled не откатился после ошибки: %+v", ib)
	}
}

func TestFixWithoutXrayHooksFails(t *testing.T) {
	api := New(Deps{Store: nil})
	if err := api.Fix(httptest.NewRequest(http.MethodPost, "/", nil)); err == nil {
		t.Fatal("без xray-хуков должна быть ошибка")
	}
}
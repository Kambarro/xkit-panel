package doctorapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func camoStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "doc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for i, id := range []string{"a", "b", "c", "off"} {
		if err := st.UpsertNode(store.Node{ID: id, Name: "Node-" + id, Host: "shared.example", Enabled: id != "off", Priority: i}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestNodeCamoChecksByIDWithoutAgent(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	want := map[string]string{"a": "ok", "b": "warn", "c": "error"}
	a := New(Deps{Store: camoStore(t), CheckNodeCamo: func(ctx context.Context, id string) (string, string) {
		deadline, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil || time.Until(deadline) > 10*time.Second {
			t.Errorf("%s: deadline=%v", id, deadline)
		}
		if want[id] == "" {
			t.Errorf("unexpected node %s", id)
		}
		return want[id], "detail-" + id
	}, RepairNodeCamo: func(context.Context, string) error { t.Error("automatic repair"); return nil }})
	var ids []string
	for _, c := range a.Checks() {
		if id, ok := strings.CutPrefix(c.ID, "node-camo:"); ok {
			ids = append(ids, id)
			if c.Status != want[id] || c.Detail != "detail-"+id || !strings.Contains(c.Name, "Node-"+id) || c.Fixable != (id == "c") || (c.FixLabel != "") != c.Fixable {
				t.Errorf("%+v", c)
			}
		}
	}
	if strings.Join(ids, ",") != "a,b,c" {
		t.Errorf("camo checks: %v", ids)
	}
}

func TestNodeCamoExpiredBudgetSkipsProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), -time.Second)
	defer cancel()
	a := New(Deps{CheckNodeCamo: func(context.Context, string) (string, string) {
		t.Error("probe started after deadline")
		return "error", "late"
	}})
	if status, _ := a.checkNodeCamo(ctx, "a"); status != "warn" {
		t.Fatalf("status=%s", status)
	}
}

func TestNodeCamoDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var nodes []store.Node
		for i := range 40 {
			nodes = append(nodes, store.Node{ID: strconv.Itoa(i), Enabled: true})
		}
		var started atomic.Int32
		a := New(Deps{CheckNodeCamo: func(ctx context.Context, id string) (string, string) {
			started.Add(1)
			if ctx.Err() != nil {
				t.Errorf("%s: already expired", id)
			}
			if id == "1" {
				return "ok", "live"
			}
			<-ctx.Done()
			return "error", "late"
		}, RepairNodeCamo: func(context.Context, string) error { return nil }})
		start := time.Now()
		checks := a.nodeCamoChecks(nodes)
		if elapsed := time.Since(start); elapsed > 20*time.Second || started.Load() >= int32(len(nodes)) || len(checks) != len(nodes) {
			t.Fatalf("%v: started %d, results %d", elapsed, started.Load(), len(checks))
		}
		for i, c := range checks {
			want := "warn"
			if i == 1 {
				want = "ok"
			}
			if c.Status != want || c.Fixable || c.Detail == "" {
				t.Errorf("%+v", c)
			}
		}
	})
}

func TestNodeCamoRepairHasOwnBudget(t *testing.T) {
	st := camoStore(t)
	synctest.Test(t, func(t *testing.T) {
		repaired := false
		a := New(Deps{Store: st, CanRepairNodeCamo: func(*http.Request) bool { return true },
			CheckNodeCamo: func(context.Context, string) (string, string) {
				time.Sleep(7 * time.Second)
				if repaired {
					return "ok", "verified"
				}
				return "error", "broken"
			},
			RepairNodeCamo: func(ctx context.Context, id string) error {
				time.Sleep(175 * time.Second)
				repaired = true
				return ctx.Err()
			},
		})
		code, err := a.fixNodeCamo(httptest.NewRequest("POST", "/api/doctor/fix", nil), "b", true)
		if code != 200 || err != nil {
			t.Fatalf("%d %v", code, err)
		}
	})
}

func TestNodeCamoRepairLog(t *testing.T) {
	st := camoStore(t)
	a := New(Deps{Store: st, CanRepairNodeCamo: func(*http.Request) bool { return true },
		CheckNodeCamo: func(context.Context, string) (string, string) { return "error", "missing" },
		RepairNodeCamo: func(context.Context, string) error {
			return errors.New("Certbot: проверка не пройдена")
		}})
	w := httptest.NewRecorder()
	a.Fix(w, httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(`{"id":"node-camo:b","confirm":true}`)))
	events, err := st.RecentEvents(1)
	if w.Code != 502 || !strings.Contains(w.Body.String(), "Certbot") || err != nil || len(events) != 1 || events[0]["kind"] != "node_camo" || !strings.Contains(fmt.Sprint(events[0]["message"]), "Certbot") || events[0]["severity"] != "error" {
		t.Fatal(w.Code, w.Body, events, err)
	}
}

func TestNodeCamoManualRepair(t *testing.T) {
	st := camoStore(t)
	for _, tc := range []struct {
		name, id, before, after string
		err                     error
		code, repairs           int
	}{
		{"confirm", "b", "error", "ok", nil, 400, 0},
		{"disabled", "off", "error", "ok", nil, 404, 0},
		{"warn", "b", "warn", "ok", nil, 409, 0},
		{"healthy", "b", "ok", "ok", nil, 409, 0},
		{"failed", "b", "error", "ok", errors.New("repair failed"), 502, 1},
		{"unverified", "b", "error", "warn", nil, 502, 1},
		{"still broken", "b", "error", "error", nil, 502, 1},
		{"success", "b", "error", "ok", nil, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repairs := 0
			a := New(Deps{Store: st, CanRepairNodeCamo: func(*http.Request) bool { return true },
				CheckNodeCamo: func(ctx context.Context, id string) (string, string) {
					if id != "b" || tc.repairs == 0 && tc.code != 409 {
						t.Fatalf("unexpected check %q", id)
					}
					if repairs == 0 {
						return tc.before, "before"
					}
					return tc.after, "after"
				}, RepairNodeCamo: func(ctx context.Context, id string) error {
					d, ok := ctx.Deadline()
					if id != "b" || !ok || time.Until(d) < 175*time.Second || time.Until(d) > 180*time.Second {
						t.Fatalf("%q: deadline=%v", id, d)
					}
					repairs++
					return tc.err
				}})
			w := httptest.NewRecorder()
			body := fmt.Sprintf(`{"id":"node-camo:%s","confirm":%t}`, tc.id, tc.name != "confirm")
			a.Fix(w, httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(body)))
			if w.Code != tc.code || repairs != tc.repairs || !strings.Contains(w.Body.String(), fmt.Sprintf(`"ok":%t`, tc.code == 200)) {
				t.Errorf("%d repairs, %d %s", repairs, w.Code, w.Body)
			}
		})
	}
}

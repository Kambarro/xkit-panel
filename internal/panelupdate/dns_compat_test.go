package panelupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func (h *workerHarness) prepareDNSStop(issue string) {
	t := h.t
	t.Helper()
	st, err := store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "route", Host: "node.invalid", Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	if !st.DNSUpdateReady(t.Context()) {
		t.Fatal("early gate should pass")
	}
	t.Setenv("H_DB", h.cfg.DB)
	t.Setenv("H_DNS_STOP", issue)
}

func (h *workerHarness) assertDNSStopRejected() {
	t := h.t
	t.Helper()
	var r UpdateResult
	raw, err := os.ReadFile(h.cfg.Result)
	if err != nil || json.Unmarshal(raw, &r) != nil || r.Status != "failed" || !r.Restored || !strings.Contains(r.Error, "DNS") {
		t.Fatalf("expected DNS refusal after stop, before replace: %s (%v)", raw, err)
	}
	state, err := os.ReadFile(h.state)
	if err != nil || string(state) != "active" || h.current().Channel != "dev" {
		t.Fatalf("previous panel not restarted: %s %v", state, err)
	}
	st, err := store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.DNSUpdateReady(t.Context()) {
		t.Fatal("lost final committed DNS state")
	}
}

func TestDNSWorkerFinalSnapshot(t *testing.T) {
	for _, scenario := range []string{"apply-unverified", "apply-pending", "offline-unverified", "offline-pending", "restore-pending"} {
		t.Run(scenario, func(t *testing.T) {
			h := newWorkerHarness(t)
			if out, e := h.run(h.job("dev")); e != nil {
				t.Fatal(out, e)
			}
			action, issue, _ := strings.Cut(scenario, "-")
			h.prepareDNSStop(issue)
			var out string
			var e error
			switch action {
			case "apply":
				out, e = h.run(h.job("main"))
			case "offline":
				out, e = h.recover("--offline")
			case "restore":
				out, e = h.recover("--offline", "--restore-data", "--yes")
			}
			if e == nil {
				t.Fatalf("accepted late %s: %s (%+v)", issue, out, h.current())
			}
			h.assertDNSStopRejected()
		})
	}
}

func TestDNSRecoveryInitialSnapshot(t *testing.T) {
	h := newWorkerHarness(t)
	if out, e := h.run(h.job("dev")); e != nil {
		t.Fatal(out, e)
	}
	if err := os.WriteFile(h.log, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.cfg.Bin); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.state, []byte("inactive"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "route", Host: "node.invalid", Enabled: false, Health: store.HealthUnverified}); err != nil {
		t.Fatal(err)
	}
	if err = st.SetSetting("exit_dns_decision_v1:route", "unreadable"); err != nil {
		t.Fatal(err)
	}
	if out, e := h.recover("--offline"); e == nil || !strings.Contains(out, "DNS") {
		t.Fatalf("pending node decision ignored without primary: %v %s", e, out)
	}
	h.noStop()
	if _, err := os.Stat(h.cfg.Bin); !os.IsNotExist(err) {
		t.Fatal("published binary despite open vote")
	}
	if _, err = st.DB().Exec(`DELETE FROM settings WHERE key='exit_dns_decision_v1:route'`); err != nil {
		t.Fatal(err)
	}
	if out, e := h.recover("--offline"); e != nil {
		t.Fatalf("disabled node blocked recovery: %v %s", e, out)
	}
	if got := h.current(); got.Channel != "main" {
		t.Fatal(got)
	}
	if _, err := VerifySnapshot(filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")); err != nil {
		t.Fatal(err)
	}
}

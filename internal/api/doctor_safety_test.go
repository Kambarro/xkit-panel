package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorHy2RepairsOnlyStaleDB(t *testing.T) {
	s, email, tag := r01LiveHy2(t)
	ib, _ := s.store.GetInbound(tag)
	// Normal sync uses DB order, not alphabetical order.
	if err := s.store.UpsertClient(store.Client{Email: "aaa@example.test", UUID: newUUID(), Enabled: true, SubID: "second"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.syncHysteria2Access(t.Context(), ib); err != nil {
		t.Fatal(err)
	}
	saved := ib.Settings
	ib.Settings = strings.ReplaceAll(saved, "22222222-3333-4444-8555-666666666666", "33333333-3333-4444-8555-666666666666")
	if ib.Settings == saved || s.store.UpsertInbound(*ib) != nil {
		t.Fatal("fixture")
	}
	if err := s.fixHysteria2(tag); err != nil {
		t.Fatal(err)
	}
	got, err := s.store.GetInbound(tag)
	if err != nil || got.Settings != saved || !inboundUserExists(t, s, tag, email) {
		t.Fatal("saved auth not repaired")
	}
}

func TestDoctorHy2DisableWinsRollback(t *testing.T) {
	s, _, tag := r01LiveHy2(t)
	// Reproduce a competing committed disable precisely at the conditional write.
	if _, err := s.store.DB().Exec(`UPDATE clients SET uuid='33333333-3333-4444-8555-666666666666'; CREATE TRIGGER disable_hy BEFORE UPDATE OF settings ON inbounds BEGIN UPDATE inbounds SET enabled=0 WHERE tag=OLD.tag; SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	if s.fixHysteria2(tag) == nil {
		t.Fatal("reported success")
	}
	ib, e := s.store.GetInbound(tag)
	if e != nil || ib == nil || ib.Enabled {
		t.Fatal("competing write did not commit")
	}
	if exists, e := s.xray.HasInboundTag(t.Context(), tag); e != nil || exists {
		t.Fatal("disabled handler reopened")
	}
}

func TestDoctorAgentRejectsAWGAfterOffer(t *testing.T) {
	isolateRestoreLock(t)
	s, login := newAPITestServer(t)
	t.Setenv("PATH", t.TempDir())
	n := store.Node{ID: "awg-after", Host: "127.0.0.1", SSHPort: 31234, Enabled: true}
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	c := s.checkOnce(func() []DoctorCheck {
		return []DoctorCheck{{ID: "node_A_agent", Code: "agent", NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Fixable: true, Status: "error"}}
	}).Checks[0]
	if c.Key == "" {
		t.Fatal("missing offer")
	}
	if err := s.store.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Enabled: true, Port: 51821}); err != nil {
		t.Fatal(err)
	}
	r := migrationRequest(`{"confirm":true,"id":"node_A_agent","key":"` + c.Key + `"}`)
	r.URL.Path = "/api/doctor/fix"
	login(r)
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, r)
	var receipt struct {
		ID  string
		Job string `json:"job_id"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Job == "" {
		t.Fatal(w.Code)
	}
	pollApplyDone(t, receipt.ID)
	state := migrationJobStatus(receipt.ID, receipt.Job)
	reason, _ := state["error"].(string)
	if state["status"] != "error" || !strings.Contains(reason, "AWG") {
		t.Fatal(state)
	}
}

func TestDoctorAgentProtectsAWG(t *testing.T) {
	s := NewServer(testStoreAPI(t), nil, "test", "test.local")
	const id = "doctor-awg"
	if e := s.store.UpsertNode(store.Node{ID: id, Name: "Fixture", Host: "127.0.0.1", Enabled: true, SSHPort: 31234}); e != nil {
		t.Fatal(e)
	}
	report := func() DoctorCheck {
		return s.checkOnce(func() []DoctorCheck {
			return []DoctorCheck{{ID: "node_Fixture_agent", Code: "agent", NodeID: id, Fixable: true, Status: "error"}}
		}).Checks[0]
	}
	if !report().Fixable {
		t.Fatal("ordinary node blocked")
	}
	cascadesMu.Lock()
	cascades[id] = &awgCascade{nodeID: id, running: true}
	cascadesMu.Unlock()
	defer func() { cascadesMu.Lock(); delete(cascades, id); cascadesMu.Unlock() }()
	if c := report(); c.Fixable || c.Key != "" {
		t.Error("offered restart on live AWG")
	}
	cascadesMu.Lock()
	delete(cascades, id)
	cascadesMu.Unlock()
	if err := s.store.UpsertAWGCascade(store.AWGCascade{NodeID: id, Enabled: true, Port: 51821}); err != nil {
		t.Fatal(err)
	}
	if c := report(); c.Fixable || c.Key != "" {
		t.Fatal("offered restart on persisted AWG")
	}
}

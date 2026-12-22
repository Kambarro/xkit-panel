package api

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"testing"
)

func draftCheck(t *testing.T, s *Server) firstChecks {
	t.Helper()
	w := httptest.NewRecorder()
	s.wizardChecklist(w, httptest.NewRequest("GET", "/api/wizard/checklist", nil))
	var check firstChecks
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &check) != nil {
		t.Fatal("check unavailable")
	}
	return check
}

func TestFirstSetupDraftBeforeConfirmation(t *testing.T) {
	s := firstLiveServer(t)
	before, _ := s.store.GetInbound(realityAnchorTag)
	if firstAction(t, s, "draft", "reality") != 200 || firstAction(t, s, "prepare", "xhttp", "hysteria2") != 200 {
		t.Fatal("draft and preview")
	}
	assertUnchanged := func() {
		t.Helper()
		anchor, err := s.store.GetInbound(realityAnchorTag)
		if err != nil || anchor == nil || *anchor != *before {
			t.Fatal("preview changed REALITY")
		}
		if used, err := s.setupEstablished(); err != nil || used || s.store.GetSetting("setup_protocols", "") != "" {
			t.Fatal("preview applied a profile or created a client")
		}
		for _, id := range firstOptional {
			if active, err := s.xray.HasInboundTag(t.Context(), firstTag(id)); err != nil || active {
				t.Fatal("unexpected listener", id)
			}
		}
	}
	assertUnchanged()
	s = NewServer(s.store, s.xray, "test", s.domain)
	step, err := s.setupProgress()
	if err != nil || step.Step != 2 || !draftCheck(t, s).OK {
		t.Fatal("preview not resumable")
	}
	if firstAction(t, s, "apply", "reality") != 409 {
		t.Fatal("apply may not override preview")
	}
	assertUnchanged()
	listener, err := net.Listen("tcp4", "0.0.0.0:8444")
	if err != nil {
		t.Fatal(err)
	}
	if draftCheck(t, s).OK || firstAction(t, s, "apply") == 200 {
		t.Fatal("ignored occupied port")
	}
	listener.Close()
	assertUnchanged()
	if firstAction(t, s, "draft", "reality") != 200 || firstAction(t, s, "apply") != 409 {
		t.Fatal("apply without preview")
	}
	if firstAction(t, s, "prepare", "reality") != 200 {
		t.Fatal("second preview")
	}
	assertUnchanged()
	if firstAction(t, s, "apply") != 200 {
		t.Fatal("confirmed apply")
	}
	saved, _ := s.setupProgress()
	if saved.Step != 3 || !draftCheck(t, s).OK || firstAction(t, s, "apply") != 409 {
		t.Fatal("not finalized or replay accepted")
	}
	w := httptest.NewRecorder()
	s.advanceSetup(w, httptest.NewRequest("POST", "/", nil), "draft", []string{"xhttp"}, saved.Revision-1)
	if w.Code != 409 {
		t.Fatal("old draft rewound completed apply")
	}
}

func TestFirstSetupPreviewRealityVisibility(t *testing.T) {
	for _, scenario := range []string{"manual", "legacy"} {
		t.Run(scenario, func(t *testing.T) {
			s := firstLiveServer(t)
			ids := []string{"reality", "xhttp"}
			if scenario == "legacy" {
				if err := s.saveProgress(setupProgress{Step: 2, Revision: 1, Selected: ids}); err != nil {
					t.Fatal(err)
				}
			} else if firstAction(t, s, "prepare", ids...) != 200 || !draftCheck(t, s).OK {
				t.Fatal("preview")
			}
			if err := s.store.SetInboundInSub(realityAnchorTag, false); err != nil {
				t.Fatal(err)
			}
			if draftCheck(t, s).OK {
				t.Error("accepted stale preview")
			}
			if firstAction(t, s, "apply") != 503 {
				t.Fatal("applied without confirmed REALITY visibility")
			}
			if used, err := s.setupEstablished(); err != nil || used {
				t.Fatal("changed installation before checking REALITY")
			}
			if ib, err := s.store.GetInbound(realityAnchorTag); err != nil || ib == nil || !ib.Enabled || ib.InSub {
				t.Fatal("manual visibility lost")
			}
			if state, err := s.setupProgress(); err != nil || state.Step != 1 || firstAction(t, s, "draft", "reality") != 200 || confirmFirst(t, s, "reality") != 200 {
				t.Fatal("could not return to selection and confirm a fresh preview")
			}
		})
	}
}

func TestFirstSetupRealityChangedDuringApply(t *testing.T) {
	s := firstLiveServer(t)
	if err := s.store.SetInboundInSub(realityAnchorTag, false); err != nil {
		t.Fatal(err)
	}
	// Simulate a manual change after preflight but before the wizard writes visibility.
	if _, err := s.store.DB().Exec(`CREATE TRIGGER show_reality AFTER INSERT ON inbounds
		WHEN NEW.tag='preset-xhttp' BEGIN UPDATE inbounds SET in_sub=1 WHERE tag='vless-reality'; END`); err != nil {
		t.Fatal(err)
	}
	if confirmFirst(t, s, "xhttp") != 503 {
		t.Fatal("ignored concurrent REALITY change")
	}
	if ib, err := s.store.GetInbound(realityAnchorTag); err != nil || ib == nil || !ib.Enabled || !ib.InSub {
		t.Fatal("concurrent visibility lost")
	}
	if cl, err := s.store.GetClient(firstEmail); err != nil || cl != nil {
		t.Fatal("provisioned despite visibility conflict")
	}
	if firstAction(t, s, "draft", "xhttp") != 200 {
		t.Fatal("cannot return to selection")
	}
}

func TestFirstSetupPreviewNoCore(t *testing.T) {
	t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
	s := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	c := setupLogin(t, s)
	if r := setupRequest(t, s, c, "protocols", `{"setup":"prepare","selected":["reality"]}`); r.Code != 200 {
		t.Fatalf("could not save preview: %d", r.Code)
	}
	if draftCheck(t, s).OK || readSetup(t, s)["wizard_step"] != float64(2) {
		t.Fatal("must not apply or lose draft if core is down")
	}
	if r := setupRequest(t, s, c, "protocols", `{"setup":"apply","revision":1}`); r.Code != 503 {
		t.Fatalf("apply without core: %d", r.Code)
	}
	if used, err := s.setupEstablished(); err != nil || used {
		t.Fatal("unexpected changes")
	}
}
func TestFirstSetupEmptyDraftIsNotAnApproval(t *testing.T) {
	s := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	c := setupLogin(t, s)
	if setupRequest(t, s, c, "protocols", `{"setup":"draft","selected":[]}`).Code != 200 {
		t.Fatal("lost cleared checkboxes")
	}
	got := readSetup(t, s)
	if ids, ok := got["wizard_selection"].([]any); !ok || len(ids) != 0 {
		t.Fatal("empty draft did not survive reload")
	}
	if setupRequest(t, s, c, "protocols", `{"setup":"prepare","selected":[],"revision":1}`).Code != 400 {
		t.Fatal("empty preview")
	}
	if setupRequest(t, s, c, "protocols", `{"setup":"apply","revision":1}`).Code != 409 {
		t.Fatal("empty apply")
	}
	s.wizardMu.Lock()
	defer s.wizardMu.Unlock()
	busy := readSetup(t, s)
	if busy["wizard_busy"] != true || busy["wizard_revision"] != nil {
		t.Fatal("busy status must not publish a writable draft")
	}
}

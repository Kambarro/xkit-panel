package api

import (
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestControlApply(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "")
	isolateRestoreLock(t)
	n := store.Node{ID: "bot-switch", Host: "192.0.2.3", Name: "west", Health: "down", SSHPort: 12345, Port: 8443, Tunnel: "ws-tls", TunnelCfg: "{}", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	m := NewBotManager(st, "")
	s.SetBotManager(m)
	c := m.control
	if c == nil {
		t.Fatal("control not installed")
	}
	ctx := t.Context()
	defer func() { applyJobsMu.Lock(); delete(applyJobs, n.ID); applyJobsMu.Unlock() }()
	plan := nodesapi.TransportPlan{ID: n.ID, Transport: "tcp-reality", OriginalPort: n.Port, Port: 8444, Revision: strings.Repeat("a", 64), Applicable: true}
	stale := n
	stale.Port++
	if c.Apply(ctx, stale, plan) || lookupApplyJob(n.ID) != nil {
		t.Fatal("wrong endpoint")
	}
	plan.Shared443 = true
	if c.Apply(ctx, n, plan) || lookupApplyJob(n.ID) != nil {
		t.Fatal("shared port")
	}
	plan.Shared443 = false
	release := s.reserveSurvey(n.ID)
	if release == nil {
		t.Fatal("busy")
	}
	if c.Apply(ctx, n, plan) || lookupApplyJob(n.ID) != nil {
		t.Fatal("bypassed survey")
	}
	release()
	if c.Apply(ctx, n, plan) {
		t.Fatal("invalid plan accepted")
	}
	j := lookupApplyJob(n.ID)
	if j == nil || migrationJobStatus(n.ID, j.jobID)["status"] != "error" {
		t.Fatal("no failed receipt")
	}
	job, ok := s.startApplyJob(n.ID, "transport", func() error { return nil })
	if !ok {
		t.Fatal("start")
	}
	if waitControlJob(ctx, n.ID, job, "transport", plan) {
		t.Fatal("wrong target")
	}
	plan.Port, plan.Transport = n.Port, "ws-tls"
	if !waitControlJob(ctx, n.ID, job, "transport", plan) {
		t.Fatal("lost receipt")
	}
	plan.Port++
	if waitControlJob(ctx, n.ID, job, "transport", plan) || waitControlJob(ctx, n.ID, "replaced", "transport", plan) || waitControlJob(ctx, n.ID, job, "doctor", plan) {
		t.Fatal("wrong port, kind or token")
	}

}

func TestControlDoctor(t *testing.T) {
	s := NewServer(testStoreAPI(t), nil, "test", "")
	isolateRestoreLock(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", dir+"/started")
	const stub = `#!/bin/sh
body=$(/bin/cat)
case "$body" in
 *'systemctl start xray'*) echo yes >>"$TRACE";echo active;;
 *'/doctor'*) if test -f "$TRACE" && test "$FAIL" != 1;then echo '[{"id":"xray","status":"ok"}]';else echo '[{"id":"xray","status":"error"}]';fi;;
 *) exit 255;;
esac
`
	if err := os.WriteFile(dir+"/ssh", []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	n := store.Node{ID: "bot-doctor", Host: "192.0.2.3", Name: "west", Health: "down", SSHPort: 12345, Port: 8443, Tunnel: "ws-tls", TunnelCfg: "{}", Enabled: true}
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	defer func() { applyJobsMu.Lock(); delete(applyJobs, "@doctor/"+n.ID); applyJobsMu.Unlock() }()
	offer := func(code string) DoctorCheck {
		return s.checkOnce(func() []DoctorCheck {
			return []DoctorCheck{{ID: "node_west_" + code, NodeID: n.ID, NodeHost: n.Host, NodePort: n.SSHPort, Code: code, Status: "error", Fixable: true}}
		}).Checks[0]
	}
	ctx := t.Context()
	ctl := s.botControl()
	old := offer("xray")
	bad := offer("agent")
	if ctl.Fix(ctx, old) || ctl.Fix(ctx, bad) {
		t.Fatal("stale or forbidden repair")
	}
	fresh := offer("xray")
	if !ctl.Fix(ctx, fresh) || ctl.Fix(ctx, fresh) {
		t.Fatal("missing repair or replay")
	}
	if out, e := os.ReadFile(dir + "/started"); e != nil || string(out) != "yes\n" {
		t.Fatal(e, string(out))
	}
	t.Setenv("FAIL", "1")
	if ctl.Fix(ctx, offer("xray")) {
		t.Fatal("no postcheck")
	}
	if lookupApplyJob(n.ID) != nil {
		t.Fatal("masked transport receipt")
	}

}

func TestControlToggleNoLiveConfirmation(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "")
	isolateRestoreLock(t)
	s.ctrl = balancer.NewController(st, nil)
	n := store.Node{ID: "bot-toggle", Host: "192.0.2.3", Name: "west", Health: "down", SSHPort: 12345, Port: 8443, Tunnel: "ws-tls", TunnelCfg: "{}"}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	target := "@toggle/" + n.ID
	defer func() { applyJobsMu.Lock(); delete(applyJobs, target); applyJobsMu.Unlock() }()
	if s.botControl().Toggle(t.Context(), n) {
		t.Fatal("no routing receipt")
	}
	j := lookupApplyJob(target)
	if j == nil || migrationJobStatus(target, j.jobID)["status"] != "error" {
		t.Fatal("no failure receipt")
	}
}

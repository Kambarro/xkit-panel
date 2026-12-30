package store

import (
	"slices"
	"strings"
	"testing"
)

func TestExitDNSDecisionRecovery(t *testing.T) {
	for _, id := range []string{"a", ""} {
		for _, publish := range []bool{false, true} {
			path := t.TempDir() + "/test.db"
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpsertNode(Node{ID: "a", Host: "a.example", Enabled: true, TunnelCfg: "private-fixture"}); err != nil {
				t.Fatal(err)
			}
			s.SetNodeLastGoodCfg("a", "old-fixture")
			p := ExitDNSPolicy{Common: []string{"9.9.9.9"}}
			if err = s.SaveExitDNSPolicy(ExitDNSPolicy{}, p); err != nil {
				t.Fatal(err)
			}
			next := p
			good := "new-fixture"
			if id == "" {
				next.Master = p.Common
				good = ""
			}
			proof := ExitDNSProof{Op: strings.Repeat("B", 26), Old: strings.Repeat("1", 64), Candidate: strings.Repeat("2", 64), Target: strings.Repeat("3", 64)}
			proof.Fingerprint, err = s.ExitDNSFingerprint(id)
			if err != nil {
				t.Fatal(err)
			}
			d, err := s.BeginExitDNS(id, p, next, nil, proof, good)
			if err != nil {
				t.Fatal(err)
			}
			if s.ResolveExitDNS(d, good, true) == nil {
				t.Fatal("unvoted publication")
			}
			if err = s.VoteExitDNS(d, p, good); err != nil {
				t.Fatal(err)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if got, e := s.EffectiveExitDNS(id); e != nil || len(got) != 0 || s.NodeLastGoodCfg("a") != "old-fixture" {
				t.Fatal("premature publication", e)
			}
			if pending, e := s.PendingExitDNS(id); !pending || e != nil {
				t.Fatal("missing journal", e)
			}
			if strings.Contains(s.GetSetting(exitDNSDecision+id, ""), "fixture") {
				t.Fatal("config in journal")
			}
			d, err = s.ReadExitDNSDecision(id)
			if err != nil || !d.Voted {
				t.Fatal(err)
			}
			newer := ExitDNSPolicy{Common: []string{"1.0.0.1"}}
			if err = s.SaveExitDNSPolicy(p, newer); err != nil {
				t.Fatal(err)
			}
			if err = s.ResolveExitDNS(d, good, publish); err != nil {
				t.Fatal(err)
			}
			if pending, e := s.PendingExitDNS(id); pending || e != nil {
				t.Fatal("journal not removed", e)
			}
			got, e := s.EffectiveExitDNS(id)
			if e != nil || publish && !slices.Equal(got, p.Common) || !publish && len(got) != 0 {
				t.Fatal("wrong receipt", got, e)
			}
			want := "old-fixture"
			if id != "" && publish {
				want = good
			}
			if s.NodeLastGoodCfg("a") != want {
				t.Fatal("wrong backup")
			}
			final, e := s.ExitDNSPolicy()
			if e != nil || !slices.Equal(final.Common, newer.Common) {
				t.Fatal("template clobbered")
			}
			if s.ResolveExitDNS(d, good, publish) == nil {
				t.Fatal("replay")
			}
			s.Close()
		}
	}
}

func TestExitDNSDecisionDurability(t *testing.T) {
	s := openTestStore(t)
	var mode int
	if err := s.DB().QueryRow(`PRAGMA synchronous`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	t.Log("SQLite synchronous", mode)
	if _, err := s.DB().Exec(`PRAGMA synchronous=OFF`); err != nil {
		t.Fatal(err)
	}
	proof := ExitDNSProof{Op: strings.Repeat("B", 26), Old: strings.Repeat("1", 64), Candidate: strings.Repeat("2", 64), Target: strings.Repeat("3", 64)}
	if _, err := s.BeginExitDNS("", ExitDNSPolicy{}, ExitDNSPolicy{}, nil, proof, ""); err == nil {
		t.Fatal("undurable begin")
	}
}

func TestExitDNSDecisionCAS(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"backup", `CREATE TRIGGER skip_backup BEFORE UPDATE OF last_good_cfg ON nodes BEGIN SELECT RAISE(IGNORE); END`},
		{"receipt", `CREATE TRIGGER skip_receipt BEFORE INSERT ON settings WHEN NEW.key='exit_dns_node_v1:a' BEGIN SELECT RAISE(IGNORE); END`},
		{"journal", `CREATE TRIGGER skip_delete BEFORE DELETE ON settings BEGIN SELECT RAISE(IGNORE); END`},
		{"identity", `UPDATE nodes SET created_at=created_at+1`},
		{"transport", `UPDATE nodes SET tunnel_cfg='changed'`},
		{"mtu", `UPDATE nodes SET mtu=1380`},
		{"endpoint", `UPDATE nodes SET ssh_port=3333`},
		{"disabled", `UPDATE nodes SET enabled=0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t)
			if err := s.UpsertNode(Node{ID: "a", Host: "a.example", Enabled: true}); err != nil {
				t.Fatal(err)
			}
			p := ExitDNSPolicy{Overrides: map[string][]string{"a": {"9.9.9.9"}}}
			fp, err := s.ExitDNSFingerprint("a")
			if err != nil {
				t.Fatal(err)
			}
			proof := ExitDNSProof{Op: strings.Repeat("B", 26), Old: strings.Repeat("1", 64), Candidate: strings.Repeat("2", 64), Target: strings.Repeat("3", 64), Fingerprint: fp}
			d, err := s.BeginExitDNS("a", ExitDNSPolicy{}, p, nil, proof, "good")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.DB().Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			if s.VoteExitDNS(d, ExitDNSPolicy{}, "good") == nil {
				t.Fatal("wrong vote")
			}
			if stored, e := s.ReadExitDNSDecision("a"); e != nil || stored.Voted || s.NodeLastGoodCfg("a") != "" {
				t.Fatal("partial write", e)
			}
			if got, e := s.EffectiveExitDNS("a"); e != nil || len(got) != 0 {
				t.Fatal("published", got, e)
			}
		})
	}
}

func TestExitDNSPendingFencesWrites(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertNode(Node{ID: "a", Host: "a.example", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "a"} {
		if err := s.SetSetting("exit_dns_decision_v1:"+id, "broken"); err != nil {
			t.Fatal(err)
		}
	}
	before := ExitDNSPolicy{}
	after := ExitDNSPolicy{Master: []string{"9.9.9.9"}}
	if s.SaveExitDNSPolicy(before, after) == nil {
		t.Fatal("master overwritten during unresolved vote")
	}
	after = ExitDNSPolicy{Overrides: map[string][]string{"a": {"9.9.9.9"}}}
	if s.ActivateExitDNS("a", before, after, nil) == nil || s.SaveExitDNSPolicy(before, after) == nil {
		t.Fatal("node overwritten during unresolved vote")
	}
	after = ExitDNSPolicy{Common: []string{"9.9.9.9"}}
	if err := s.SaveExitDNSPolicy(before, after); err != nil {
		t.Fatal(err)
	}
	got, err := s.ExitDNSPolicy()
	if err != nil || !slices.Equal(got.Common, after.Common) || len(got.Master) != 0 {
		t.Fatal(err)
	}
}

package store

import (
	"slices"
	"testing"
)

func TestExitDNSLegacyReadOnly(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertNode(Node{ID: "a", Host: "node.example.org"}); err != nil {
		t.Fatal(err)
	}
	changes := func() int {
		var n int
		if e := s.DB().QueryRow(`SELECT total_changes()`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	before := changes()
	for _, id := range []string{"", "a"} {
		servers, err := s.EffectiveExitDNS(id)
		if err != nil || len(servers) != 0 {
			t.Fatalf("legacy %q: %v %v", id, servers, err)
		}
	}
	if _, err := s.EffectiveExitDNS("unknown"); err == nil {
		t.Fatal("несуществующая нода")
	}
	if changes() != before {
		t.Fatal("чтение изменило БД")
	}
}

func TestExitDNSRejectsUntrustedLists(t *testing.T) {
	s := openTestStore(t)
	for _, raw := range []string{`null`, `["127.0.0.1"]`, `["::"]`, `["::ffff:8.8.8.8"]`, `["ff02::1"]`, `["fe80::a%lo"]`, `["10.1.1.1"]`, `["169.254.169.254"]`, `["100.64.0.1"]`, `["192.0.2.1"]`, `["240.0.0.1"]`, `["1.1.1.1:53"]`, `["tcp://1.1.1.1:22"]`, `["tls://dns.google"]`, `["https://dns.google/dns-query"]`, `["https://user@1.1.1.1/dns-query"]`, `["https://1.1.1.1/dns-query?token=hidden"]`, `["tcp+local://1.1.1.1"]`, `["9.9.9.9","9.9.9.9"]`, `["1.1.1.1","8.8.8.8","1.0.0.1","8.8.4.4"]`} {
		if err := s.SetSetting(exitDNSMaster, raw); err != nil {
			t.Fatal(err)
		}
		if got, err := s.EffectiveExitDNS(""); err == nil || len(got) != 0 {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{`["9.9.9.9","tcp://1.1.1.1:53","https://8.8.8.8/dns-query"]`, `["2606:4700:4700::1111","tcp://[2606:4700:4700::1111]:53"]`} {
		if err := s.SetSetting(exitDNSMaster, raw); err != nil {
			t.Fatal(err)
		}
		if got, err := s.EffectiveExitDNS(""); err != nil || len(got) == 0 {
			t.Fatal(err)
		}
	}
}

func TestExitDNSPerNodeCAS(t *testing.T) {
	s := openTestStore(t)
	for _, id := range []string{"a", "b"} {
		if err := s.UpsertNode(Node{ID: id, Host: id + ".example"}); err != nil {
			t.Fatal(err)
		}
	}
	zero, err := s.ExitDNSPolicy()
	if err != nil {
		t.Fatal(err)
	}
	p := ExitDNSPolicy{Master: []string{"1.0.0.1"}, Common: []string{"9.9.9.9"}, Overrides: map[string][]string{"a": {"8.8.4.4"}}}
	if err = s.SaveExitDNSPolicy(zero, p); err != nil {
		t.Fatal(err)
	}
	check := func(id string, want []string) {
		t.Helper()
		got, e := s.EffectiveExitDNS(id)
		if e != nil || !slices.Equal(got, want) {
			t.Fatalf("%q: %v %v want %v", id, got, e, want)
		}
	}
	check("", p.Master)
	check("a", nil)
	check("b", nil)
	if err = s.SaveExitDNSPolicy(zero, zero); err == nil {
		t.Fatal("устаревшая запись")
	}
	for _, id := range []string{"a", "b"} {
		if err := s.ActivateExitDNS(id, p, p, nil); err != nil {
			t.Fatal(err)
		}
	}
	check("a", p.Overrides["a"])
	check("b", p.Common)
	next := p
	next.Common = []string{"1.1.1.1"}
	if err = s.SaveExitDNSPolicy(p, next); err != nil {
		t.Fatal(err)
	}
	if s.ActivateExitDNS("a", p, p, p.Overrides["a"]) == nil || s.ActivateExitDNS("b", next, next, nil) == nil {
		t.Fatal("устаревшее подтверждение")
	}
	check("b", p.Common)
	inherited := next
	inherited.Overrides = nil
	if err = s.ActivateExitDNS("a", next, inherited, p.Overrides["a"]); err != nil {
		t.Fatal(err)
	}
	check("a", next.Common)
	check("b", p.Common)
	if err = s.ActivateExitDNS("b", inherited, inherited, p.Common); err != nil {
		t.Fatal(err)
	}
	check("b", next.Common)
	for _, bad := range []ExitDNSPolicy{{Common: []string{"127.0.0.1"}}, {Overrides: map[string][]string{"x": {"1.1.1.1"}}}, {Overrides: map[string][]string{"b": {}}}} {
		if s.SaveExitDNSPolicy(inherited, bad) == nil {
			t.Fatal("недопустимый шаблон принят")
		}
	}
	if s.ActivateExitDNS("b", inherited, zero, next.Common) == nil {
		t.Fatal("подтверждение ноды изменило общие параметры")
	}
	check("", p.Master)
	check("b", next.Common)
}

func TestExitDNSIdentityAndRollback(t *testing.T) {
	file := t.TempDir() + "/test.db"
	s, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	n := Node{ID: "a", Host: "old.example.org", Tunnel: "ws-tls"}
	if err := s.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	start := ExitDNSPolicy{Common: []string{"9.9.9.9"}}
	if err = s.SaveExitDNSPolicy(ExitDNSPolicy{}, start); err != nil {
		t.Fatal(err)
	}
	if err = s.ActivateExitDNS(n.ID, start, start, nil); err != nil {
		t.Fatal(err)
	}
	next := ExitDNSPolicy{Common: []string{"8.8.4.4"}}
	if err = s.SaveExitDNSPolicy(start, next); err != nil {
		t.Fatal(err)
	}
	custom := next
	custom.Overrides = map[string][]string{"a": {"1.1.1.1"}}
	if err = s.ActivateExitDNS(n.ID, next, custom, start.Common); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, e := s.EffectiveExitDNS("a"); e != nil || !slices.Equal(got, custom.Overrides["a"]) {
		t.Fatal("потеряны настройки после открытия")
	}
	if err = s.RollbackExitDNS(n.ID, next, custom, start.Common); err != nil {
		t.Fatal(err)
	}
	if got, e := s.EffectiveExitDNS("a"); e != nil || !slices.Equal(got, start.Common) {
		t.Fatal("при откате применён новый общий список")
	}
	if err = s.RollbackExitDNS(n.ID, next, custom, start.Common); err == nil {
		t.Fatal("двойной откат")
	}
	if err = s.ActivateExitDNS(n.ID, next, custom, start.Common); err != nil {
		t.Fatal(err)
	}
	n.Host = "new.example.org"
	if err = s.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if got, e := s.EffectiveExitDNS("a"); e != nil || len(got) != 0 {
		t.Fatal("политика унаследована другой машиной")
	}
	if p, e := s.ExitDNSPolicy(); e != nil || len(p.Overrides) != 0 {
		t.Fatal("чужое переопределение")
	}
	if err = s.DeleteNodeRows(t.Context(), n.ID); err != nil {
		t.Fatal(err)
	}
	if _, e := s.EffectiveExitDNS(n.ID); e == nil {
		t.Fatal("политика осталась у удалённой ноды")
	}
}
func TestExitDNSCASRejectsSilentDrop(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertNode(Node{ID: "a", Host: "a.example.org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`CREATE TRIGGER skip_dns BEFORE INSERT ON settings WHEN NEW.key='exit_dns_node_v1:a' BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	next := ExitDNSPolicy{Master: []string{"1.1.1.1"}, Common: []string{"8.8.8.8"}, Overrides: map[string][]string{"a": {"9.9.9.9"}}}
	if err := s.SaveExitDNSPolicy(ExitDNSPolicy{}, next); err == nil {
		t.Fatal("тихий отказ записи не обнаружен")
	}
	got, err := s.ExitDNSPolicy()
	if err != nil || !got.equal(ExitDNSPolicy{}) {
		t.Fatal("частичная запись", err)
	}
}

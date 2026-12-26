package restore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/clientsapi"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

// backup.Create reads fixed host paths. Never run this integration test unless
// these paths have been masked inside a private mount and network namespace.
func TestPortabilityBackupRestore(t *testing.T) {
	if os.Getenv("XKIT_PORTABILITY_ISOLATED") != "1" {
		t.Skip("requires private user/mount/network namespaces and tmpfs masks")
	}
	for _, p := range []string{"/var/lib", "/usr/local/etc", "/etc/letsencrypt", "/etc/xkit-panel", "/var/www"} {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err != nil || st.Type != 0x01021994 {
			t.Fatalf("%s is not masked by tmpfs: %v", p, err)
		}
	}
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	db := filepath.Join(root, "panel.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := store.Open(db)
	must(err)
	must(s.SetSetting("domain", "move.example.test"))
	must(s.SetSetting("secret_path", "old-admin"))
	must(s.SetRoutingMode("ru-direct"))
	must(s.SetAlwaysRules(routing.AlwaysRules{BlockCategories: []string{"geosite:youtube", "geoip:telegram"}, ProxyDomains: []string{"vk.com"}, DirectDomains: []string{"direct.example"}, BlockDomains: []string{"deny.example"}, DirectIPs: []string{"192.0.2.0/24"}}))
	for i, proto := range []string{"vless", "trojan", "vmess", "shadowsocks", "hysteria2"} {
		ib := store.Inbound{Tag: proto, Protocol: proto, Port: 12000 + i, Network: "tcp", Security: "tls", Enabled: true, InSub: true, Settings: `{"method":"aes-128-gcm","password":"synthetic","realityPub":"testPublicKey","realitySid":"abcd"}`, Stream: `{"tlsSettings":{"serverName":"move.example.test"},"wsSettings":{"path":"/synthetic"}}`}
		if proto == "hysteria2" {
			ib.Port = 8446 // A historical default is also a valid explicit choice.
		}
		if proto == "vless" {
			ib.Security = "reality"
		}
		if proto == "vmess" {
			ib.Network = "ws"
			ib.Hidden = true
			ib.PublicPort = 443
		}
		must(s.UpsertInbound(ib))
	}
	must(s.UpsertSquad(store.Squad{ID: "synthetic-squad", Name: "Synthetic", Inbounds: []string{"trojan"}}))
	for i, email := range []string{"all@example.test", "squad@example.test", "override@example.test"} {
		must(s.UpsertClient(store.Client{Email: email, UUID: fmt.Sprintf("abcdef01-4321-4100-a000-%012d", i), SubID: strings.Repeat(fmt.Sprint(i+1), 24), Name: email, Enabled: true, Expiry: 2000000000, QuotaBytes: 9000000, UsedBytes: 1234}))
		must(s.SetAdsBlock(email, 2))
		must(s.SetAllowCustomRouting(email, true))
		must(s.SetClientRouting(email, "custom", store.CustomRules{DirectSites: []string{"client.example"}, BlockSites: []string{"client-block.example"}}))
	}
	must(s.AssignSquad("squad@example.test", "synthetic-squad"))
	must(s.AssignSquad("override@example.test", "synthetic-squad"))
	must(s.SetClientProtocols("override@example.test", []string{"vmess"}))
	must(s.UpsertNode(store.Node{ID: "node-test", Name: "Synthetic node", Country: "DE", Host: "192.0.2.10", Port: 10443, SSHPort: 2222, Tunnel: "vless", TunnelCfg: `{"test":true}`, Priority: 3, Enabled: true}))
	must(s.SetAssignment(store.Assignment{Email: "all@example.test", Country: "DE", NodeID: "node-test", RuleTag: "synthetic-rule", Status: "active"}))
	must(s.SaveAWGServer(store.AWGServer{Enabled: true, Port: 51820, Iface: "awg-test", Subnet: "10.77.0.0/24", PrivateKey: "synthetic-server-private", PublicKey: "synthetic-server-public", Params: `{"jc":4}`, DNS: "192.0.2.53", Managed: true}))
	must(s.UpsertAWGPeer(store.AWGPeer{Email: "all@example.test", Name: "synthetic-peer", PrivateKey: "synthetic-peer-private", PublicKey: "synthetic-peer-public", PresharedKey: "synthetic-psk", Address: "10.77.0.2", Enabled: true}))
	type clientState struct {
		Client       *store.Client
		Links        []string
		Effective    []string
		Source, Mode string
		Rules        store.CustomRules
		Allowed      bool
		Ads          int
		URL          string
	}
	type snapshot struct {
		Clients     map[string]clientState
		Inbounds    []store.Inbound
		Nodes       []store.Node
		Assignments []store.Assignment
		Squads      []store.Squad
		AWG         *store.AWGServer
		Peer        *store.AWGPeer
		Rules       routing.AlwaysRules
		Mode, Incy  string
	}
	capture := func(s *store.Store) snapshot {
		v := snapshot{Clients: map[string]clientState{}, Rules: s.AlwaysRules(), Mode: s.RoutingMode()}
		v.Inbounds, err = s.AllInbounds()
		must(err)
		v.Nodes, err = s.AllNodesFull()
		must(err)
		v.Assignments, err = s.AllAssignments()
		must(err)
		v.Squads, err = s.AllSquads()
		must(err)
		v.AWG, err = s.GetAWGServer()
		must(err)
		v.Peer, err = s.GetAWGPeer("all@example.test")
		must(err)
		domain := s.GetSetting("domain", "")
		api := clientsapi.API{Store: s, Domain: func() string { return domain }}
		// Mirror the production AWGPeerBySubID adapter; VPNLink itself is real.
		api.AWGPeerLink = func(subID string) string {
			var email string
			if s.DB().QueryRow(`SELECT email FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email) != nil {
				return ""
			}
			p, e := s.GetAWGPeer(email)
			must(e)
			if p == nil || !p.Enabled || !v.AWG.Enabled {
				return ""
			}
			var params amnezia.AWGParams
			must(json.Unmarshal([]byte(v.AWG.Params), &params))
			if mtu := s.ClientMTU(email); mtu > 0 {
				params.MTU = mtu
			}
			return (amnezia.Peer{Name: p.Name, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey, PresharedKey: p.PresharedKey, Address: p.Address, ServerPub: v.AWG.PublicKey, Endpoint: fmt.Sprintf("%s:%d", domain, v.AWG.Port), Params: params, DNS: v.AWG.DNS}).VPNLink()
		}
		for _, email := range []string{"all@example.test", "squad@example.test", "override@example.test"} {
			c, e := s.GetClient(email)
			must(e)
			if c == nil {
				t.Fatalf("missing client %s", email)
			}
			links := api.SubscriptionLinks(c.UUID, email, c.Name, c.SubID)
			sort.Strings(links)
			eff, source := s.EffectiveProtocols(email)
			sort.Strings(eff)
			mode, rules, allowed := s.ClientRouting(email)
			v.Clients[email] = clientState{c, links, eff, source, mode, rules, allowed, s.AdsBlock(email), "https://" + s.GetSetting("domain", "") + "/" + s.SubPrefix() + "/" + c.SubID}
		}
		v.Incy = subscription.IncyPolicy("synthetic", routing.BaseRules{}, v.Rules, 2, routing.DefaultDNS(), nil)
		return v
	}
	must(s.SetSetting("bal_node_alert_pct", "91"))
	_, err = s.SetNodeWarning(t.Context(), "node-test", 84)
	must(err)
	before := capture(s)
	for _, scheme := range []string{"vless://", "trojan://", "vmess://", "ss://", "hysteria2://", "vpn://"} {
		found := false
		for _, link := range before.Clients["all@example.test"].Links {
			if strings.HasPrefix(link, scheme) {
				found = true
			}
		}
		if !found {
			t.Errorf("fixture missing %s", scheme)
		}
	}
	if c := before.Clients["squad@example.test"]; c.Source != "squad" || len(c.Links) != 1 || !strings.HasPrefix(c.Links[0], "trojan://") {
		t.Errorf("squad precedence: %+v", c)
	}
	if c := before.Clients["override@example.test"]; c.Source != "client" || len(c.Links) != 1 || !strings.HasPrefix(c.Links[0], "vmess://") {
		t.Errorf("client precedence: %+v", c)
	}
	arc, err := backup.NewManager(s, filepath.Join(root, "backups"), db).Create(context.Background())
	must(err)
	must(s.Close())
	must(os.Rename(db, filepath.Join(root, "source.db")))
	dest, err := store.Open(db)
	must(err)
	must(dest.SetSetting("domain", "move.example.test"))
	must(dest.SetSetting("secret_path", "new-admin"))
	_, err = dest.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('owner','CURRENT',0)`)
	must(err)
	must(dest.Close())
	deps, _, _ := makeDeps(t, root)
	must(Apply(arc, deps))
	s, err = store.Open(db)
	must(err)
	defer s.Close()
	after := capture(s)
	budget, err := s.ReadNodeBilling(t.Context(), "node-test")
	must(err)
	if budget.WarningPct != 84 || budget.DefaultWarningPct != 91 {
		t.Fatal("node warning override or global threshold lost after restore")
	}
	checks := []struct {
		name string
		a, b any
	}{{"clients, subscription URLs, links and client rules", before.Clients, after.Clients}, {"inbounds", before.Inbounds, after.Inbounds}, {"nodes", before.Nodes, after.Nodes}, {"assignments", before.Assignments, after.Assignments}, {"squads", before.Squads, after.Squads}, {"AWG server", before.AWG, after.AWG}, {"AWG peer including keys", before.Peer, after.Peer}, {"owner rules", before.Rules, after.Rules}, {"routing mode", before.Mode, after.Mode}, {"INCY policy", before.Incy, after.Incy}}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if !reflect.DeepEqual(c.a, c.b) {
				t.Errorf("before: %#v\nafter: %#v", c.a, c.b)
			}
		})
	}
	if s.GetSetting("secret_path", "") != "new-admin" {
		t.Error("destination identity not retained")
	}
	prefix := "incy://routing/onadd/"
	if !strings.HasPrefix(after.Incy, prefix) {
		t.Fatal("missing INCY policy")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(after.Incy, prefix))
	must(err)
	var policy map[string]any
	must(json.Unmarshal(raw, &policy))
	direct, _ := policy["DirectSites"].([]any)
	for _, d := range direct {
		if d == "domain:vk.com" {
			t.Error("INCY owner proxy exception lost to direct rule")
		}
	}
	if policy["GlobalProxy"] != "true" || !strings.HasSuffix(fmt.Sprint(policy["RouteOrder"]), "direct") {
		t.Errorf("unexpected INCY priority: %v", policy)
	}
}

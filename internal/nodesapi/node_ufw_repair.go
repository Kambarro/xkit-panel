package nodesapi

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

//go:embed node_ufw.py
var nodeUFWProgram string

type ufwChecks struct {
	resolve camoResolver
	traffic func(context.Context, map[string]any) (time.Duration, error)
	https   func(context.Context, string, string, string) error
}

func (n camoTarget) ufwNode() store.Node {
	return store.Node{ID: n.id, Host: n.host, SSHPort: n.ssh, Tunnel: n.transport, Port: n.port}
}

// Prove the saved domain, credentials, TLS and single hop against the actual
// master outbound. The only permitted substitution in the probe is its IP.
func (a *API) ufwIdentity(ctx context.Context, id string) (camoTarget, map[string]any, error) {
	invalid := errors.New("не подтверждены действующая нода и исходящий туннель Hysteria2 на UDP 443")
	if a.Store == nil || id == "" {
		return camoTarget{}, nil, invalid
	}
	n, err := a.camoNode(ctx, id)
	var awg bool
	if err != nil || !ufwTarget(n.ufwNode()) || a.CheckTransportChange(id) != nil || SiteMigrationPending(a.Store, id) {
		return n, nil, invalid
	}
	if a.Store.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=? AND enabled=1)`, id).Scan(&awg) != nil || awg {
		return n, nil, invalid
	}
	var cfg struct{ SNI, Hy2Pass, Hy2Obfs, Transport string }
	if json.Unmarshal([]byte(n.config), &cfg) != nil || cfg.Hy2Pass == "" || !strings.EqualFold(cfg.SNI, n.host) || cfg.Transport != "" && cfg.Transport != "hysteria2" && cfg.Transport != "hy2" {
		return n, nil, invalid
	}
	params := tunnel.Params{Host: n.host, Port: n.port, Transport: tunnel.Hysteria2, SNI: cfg.SNI, Hy2Pass: cfg.Hy2Pass, Hy2Obfs: cfg.Hy2Obfs}
	expected, err := params.MasterOutbound(id)
	if err != nil {
		return n, nil, invalid
	}
	raw, err := a.masterSnapshot()
	var root struct{ Outbounds []map[string]any }
	if err != nil || json.Unmarshal(raw, &root) != nil {
		return n, nil, invalid
	}
	var ob map[string]any
	for _, v := range root.Outbounds {
		if v["tag"] == id {
			if ob != nil {
				return n, nil, invalid
			}
			ob = v
		}
	}
	got, _ := json.Marshal(ob)
	want, _ := json.Marshal(expected)
	if !bytes.Equal(got, want) {
		return n, nil, invalid
	}
	return n, ob, nil
}

func (a *API) RepairNodeUFW(id string) error {
	return a.repairNodeUFW(id, ufwChecks{resolve: net.DefaultResolver.LookupNetIP, traffic: CheckPathOutbound, https: func(c context.Context, domain, addr, digest string) error {
		return verifyCamoHTTPS(c, domain, addr, digest, nil)
	}})
}

func (a *API) repairNodeUFW(id string, checks ufwChecks) (err error) {
	unlock, err := a.LockNodeChange(id)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, ob, err := a.ufwIdentity(ctx, id)
	if err != nil {
		return err
	}
	ip, conn, err := n.pinResolved(ctx, checks.resolve, nil)
	if err != nil {
		return err
	}
	peer, dst := installationPeers(conn)
	ob["settings"].(map[string]any)["address"] = ip.String()
	if !validPathOutbound(ob) {
		return errors.New("не подтверждён адрес туннеля ноды")
	}
	sameSSH := func(line string) bool {
		src, local, ok := sshEndpoints(line, n.ssh)
		return ok && src == peer && local == dst.String()
	}
	cmd := n.command(ctx, ip, "python3 -I -c "+ShellQuote(nodeUFWProgram))
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	var diagnostic securityOutput
	cmd.Stderr = &diagnostic
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return errors.New("не удалось начать проверку UFW по SSH")
	}
	applied, confirmed := false, false
	defer func() {
		in.Close()
		waitErr := cmd.Wait()
		if confirmed && waitErr == nil && ctx.Err() == nil {
			return
		}
		if applied && !strings.HasPrefix(diagnostic.data.String(), "rolled-back\n") {
			err = errors.Join(err, errors.New("итог изменения UFW не подтверждён; проверьте правила ноды вручную"))
		} else if err == nil {
			err = errors.New("изменение UFW не подтверждено")
		}
	}()
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 1<<20)
	var page, inventory string
	for _, decision := range []string{"apply", "commit"} {
		var state struct{ Connection, Inventory, UFW string }
		if !lines.Scan() || json.Unmarshal(lines.Bytes(), &state) != nil || !sameSSH(state.Connection) {
			return errors.New("не подтверждены SSH и состояние UFW ноды")
		}
		if applied && state.Inventory != inventory {
			return errors.New("адреса ноды изменились до подтверждения UFW")
		}
		inventory = state.Inventory
		fw := nodeFirewall(state.UFW, n.ufwNode(), state.Connection+"\n"+state.Inventory, peer, dst, routeSource)
		if !applied && !fw.Repairable || applied && !fw.OK {
			return errors.New("правила UFW не соответствуют безопасному плану очистки")
		}
		probe, stop := context.WithTimeout(ctx, 35*time.Second)
		digest, e := n.checkUFWAccess(probe, ip, ob, checks, sameSSH)
		stop()
		if e != nil {
			return e
		}
		if applied && page != digest {
			return errors.New("содержимое CAMO изменилось")
		}
		page = digest
		current, _, e := a.ufwIdentity(ctx, id)
		if e != nil || current != n || ctx.Err() != nil {
			return errors.New("параметры ноды изменились до подтверждения UFW")
		}
		if _, e = fmt.Fprintln(in, decision); e != nil {
			return errors.New("не удалось подтвердить изменение UFW")
		}
		applied = true
	}
	confirmed = lines.Scan() && lines.Text() == "committed"
	return nil
}

// A fresh strict SSH login checks the same endpoints and the published index;
// fetch it independently over HTTPS, and send traffic via a fresh Hy2 session.
func (n camoTarget) checkUFWAccess(ctx context.Context, ip netip.Addr, ob map[string]any, checks ufwChecks, sameSSH func(string) bool) (string, error) {
	domain := strings.ToLower(n.host)
	remote := `printf '%s\n' "$SSH_CONNECTION"; python3 -I -c ` + ShellQuote(camoWebProgram) + " " + ShellQuote(domain) + " check"
	cmd := n.command(ctx, ip, remote)
	var out securityOutput
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", errors.New("не подтверждены новый вход SSH и локальный HTTPS CAMO")
	}
	line, reply, _ := strings.Cut(out.data.String(), "\n")
	digest, ok := strings.CutPrefix(strings.TrimSpace(reply), "CAMO_READY ")
	if _, e := hex.DecodeString(digest); !sameSSH(line) || !ok || len(digest) != 64 || e != nil {
		return "", errors.New("не подтверждена идентичность SSH или CAMO")
	}
	if err := checks.https(ctx, domain, net.JoinHostPort(ip.String(), "443"), digest); err != nil {
		return "", errors.New("не подтверждено содержимое CAMO по HTTPS с мастера")
	}
	if _, err := checks.traffic(ctx, ob); err != nil || ctx.Err() != nil {
		return "", errors.New("не подтверждён обмен данными в туннеле Hysteria2")
	}
	return digest, nil
}

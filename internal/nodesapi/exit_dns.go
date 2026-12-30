package nodesapi

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// FreedomIPv4 is shared by the generator and the master ownership check.
func FreedomIPv4(tag string) map[string]any {
	return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"}}
}

// One template for first provision, repair, MTU and transport changes. Empty
// input is the historical Xray default, not the unconfirmed common template.
func nodeConfig(tp tunnel.Params, servers []string) (map[string]any, error) {
	if err := store.ValidateExitDNS(servers); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1", "8.8.8.8"}
	}
	ib, err := tp.NodeInbound()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"dns":       map[string]any{"servers": servers, "queryStrategy": "UseIPv4"},
		"inbounds":  []any{ib},
		"outbounds": []any{FreedomIPv4("direct"), map[string]any{"tag": "blackhole", "protocol": "blackhole"}},
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": []any{map[string]any{"type": "field", "port": "0-65535", "outboundTag": "direct"}}},
	}, nil
}

func BuildNodeConfig(tp tunnel.Params, servers []string) ([]byte, error) {
	cfg, err := nodeConfig(tp, servers)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}

var ErrMTUOutcomeUnknown = errors.New("итог изменения MTU неизвестен: перед повтором проверьте ноду и мастер")

const mtuWorker = `
def mtu_identity(value):
    return hashlib.sha256(json.dumps([op, value]).encode()).hexdigest()

signal.signal(signal.SIGALRM, input_timeout)
for sig in STOP_SIGNALS:
    signal.signal(sig, cancel)
signal.alarm(20)
`

// Reuse the transport worker's inode-checked exchange. Keep both files under
// its directory lock until the master has accepted the matching outbound.
const mtuExchange = `
op, old, new = json.loads(sys.stdin.buffer.readline(2 << 20))
signal.alarm(0)
with ExitStack() as locks:
    lock_migration(locks)
    original = xray_snapshot(XRAY_CONFIG)
    if hashlib.sha256(original[-1]).hexdigest() != old or trusted(XRAY_CONFIG.parent/'.xkit-dns-intent'):
        raise ValueError
    with ExitStack() as undo:
        commit = prepare_xray(original, new.encode(), undo, op)
        live = xray_unit()
        candidate = xray_snapshot(XRAY_CONFIG)
        if candidate[-1] != new.encode():
            raise ValueError
        print('applied', mtu_identity(original[:-1]), mtu_identity(candidate[:-1]), mtu_identity(live), flush=True)
        signal.alarm(80)
        try:
            accepted = sys.stdin.buffer.readline(128) == (op+'\n').encode() and not cancelled
        finally:
            signal.alarm(0)
        if accepted:
            if xray_unit() != live:
                raise ValueError
            commit()
            undo.pop_all()
    if not accepted and xray_snapshot(XRAY_CONFIG) != original:
        raise ValueError
    print('committed' if accepted else 'reverted', flush=True)
`

// A matching MSS alone cannot distinguish a committed operation from an
// interrupted exchange, a replacement file or a different Xray process.
const mtuInspect = `
op, old, new, before, after, staged_pid = json.loads(sys.stdin.buffer.readline(1024))
signal.alarm(0)
with ExitStack() as locks:
    lock_migration(locks)
    pending, done = reality_paths(op)
    if trusted(pending, True) or trusted(XRAY_CONFIG.parent/'.xkit-dns-intent'):
        raise ValueError
    live = xray_unit()
    current = xray_snapshot(XRAY_CONFIG)
    committed = trusted(done, True)
    original = xray_snapshot(done/'config.json') if committed else current
    # A completed rollback restarts Xray; the staged PID cannot attest to it.
    if committed != (mtu_identity(live) == staged_pid):
        raise ValueError
    if mtu_identity(original[:-1]) != before or hashlib.sha256(original[-1]).hexdigest() != old:
        raise ValueError
    if committed and (mtu_identity(current[:-1]) != after or hashlib.sha256(current[-1]).hexdigest() != new):
        raise ValueError
    if (xray_unit() != live or xray_snapshot(XRAY_CONFIG) != current or trusted(pending, True) or
            trusted(done, True) != committed or (committed and xray_snapshot(done/'config.json') != original)):
        raise ValueError
    print(op, 'committed' if committed else 'reverted', flush=True)
`

func mtuCommand(body string) string {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	return "exec /usr/bin/python3 -I -c " + ShellQuote(web+"\n"+migrationWorker+mtuWorker+body)
}

func (a *API) inspectMTU(endpoint sshEndpoint, op, old, newHash string, identities []string) error {
	// The exchange itself may have timed out. Only read the original target;
	// never resend the vote or the candidate.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proof, _ := json.Marshal(append([]string{op, old, newHash}, identities...))
	out, err := a.runEnabledSSH(ctx, endpoint.id, endpoint.host, endpoint.port, mtuCommand(mtuInspect), strings.NewReader(string(proof)+"\n"))
	if err == nil {
		switch out {
		case op + " committed\n":
			return nil
		case op + " reverted\n":
			return errors.New("нода вернула прежнюю конфигурацию Xray")
		}
	}
	return ErrMTUOutcomeUnknown
}

func (a *API) ExchangeNodeMTU(id, host, previous, next string, apply func() error) error {
	failed := errors.New("применение или возврат конфигурации ноды не подтверждены")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd, endpoint := a.nodeSSHCommand(ctx, host, mtuCommand(mtuExchange))
	if endpoint.id != id || id == "" {
		return failed
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return failed
	}
	out, err := cmd.StdoutPipe()
	if err != nil || a.startEnabledTarget(ctx, id, host, endpoint.port, cmd.Start) != nil {
		in.Close()
		return failed
	}
	waited := false
	defer func() {
		in.Close()
		if !waited {
			cmd.Wait()
		}
	}()
	scan := bufio.NewScanner(io.LimitReader(out, 256))
	op := rand.Text()
	old := siteHash([]byte(previous))
	if json.NewEncoder(in).Encode([]string{op, old, next}) != nil || !scan.Scan() {
		return failed
	}
	proof := strings.Split(scan.Text(), " ")
	if len(proof) != 4 || proof[0] != "applied" {
		return failed
	}
	for _, identity := range proof[1:] {
		if !siteDigest.MatchString(identity) {
			return failed
		}
	}
	err = apply()
	var voteErr error
	want := "committed"
	if err != nil {
		want = "reverted"
	} else {
		_, voteErr = io.WriteString(in, op+"\n")
	}
	in.Close()
	ok := scan.Scan() && scan.Text() == want && !scan.Scan() && scan.Err() == nil
	waited = true
	if cmd.Wait() != nil || !ok || voteErr != nil {
		if err == nil {
			return a.inspectMTU(endpoint, op, old, siteHash([]byte(next)), proof[1:])
		}
		return errors.Join(err, failed)
	}
	return err
}

// Check the actual file under LockNodeChange. In particular a DB restore or
// a lost DNS commit must not let startup MTU sync overwrite the node's DNS.
func (a *API) NodeExitDNS(id, host, previous string) ([]string, error) {
	invalid := errors.New("конфигурация ноды не соответствует подтверждённым настройкам Xray и DNS")
	var cfg map[string]any
	if id == "" || jsonv2.Unmarshal([]byte(previous), &cfg) != nil {
		return nil, invalid
	}
	servers, err := a.Store.EffectiveExitDNS(id)
	if err != nil {
		return nil, err
	}
	var tr, tc string
	var port int
	if a.Store.DB().QueryRow(`SELECT tunnel,port,tunnel_cfg FROM nodes WHERE id=? AND host=?`, id, host).Scan(&tr, &port, &tc) != nil {
		return nil, invalid
	}
	in, _ := cfg["inbounds"].([]any)
	if len(in) != 1 {
		return nil, invalid
	}
	ib, _ := in[0].(map[string]any)
	if ib["tag"] != "vless-tunnel" {
		return nil, invalid
	}
	prior := a.paramsFromCfg(tr, host, port, tc)
	expected, err := nodeConfig(prior, servers)
	if err != nil {
		return nil, invalid
	}
	// The MTU row may have been updated before delivery. Only the previous
	// segment size may differ, not other socket options, credentials or rules.
	stream, _ := ib["streamSettings"].(map[string]any)
	if opt, ok := stream["sockopt"]; ok {
		opts, _ := opt.(map[string]any)
		mss, number := opts["tcpMaxSeg"].(float64)
		if !prior.MTUSupported() || len(opts) != 1 || !number || mss < 1 || mss > 65535 || mss != float64(int(mss)) {
			return nil, invalid
		}
		delete(stream, "sockopt")
	}
	if _, ok := cfg["dns"]; !ok && len(servers) == 0 {
		// Legacy nodes may omit these sections, never the generated inbound.
		for _, key := range []string{"dns", "log", "outbounds", "routing"} {
			if _, present := cfg[key]; !present {
				delete(expected, key)
			}
		}
		if ob, ok := cfg["outbounds"].([]any); ok && len(ob) == 0 {
			expected["outbounds"] = []any{}
		}
	}
	if !sameJSON(cfg, expected) {
		return nil, invalid
	}
	return servers, nil
}

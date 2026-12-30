package nodesapi

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
)

var (
	ErrDNSUnconfirmed = errors.New("итог изменения DNS Xray не подтверждён; сверьте конфигурацию и политику до следующего действия")
	errDNSChanged     = errors.New("не подтверждены конфигурация Xray, доступ или ответы DNS; повторите проверку")
	ErrDNSReverted    = errors.New("изменение DNS отменено, исходный файл и запуск Xray подтверждены")
)

// A fresh process has no authority to reuse a preview from before recovery.
var dnsStampKey = []byte(rand.Text())

func dnsStamp(identity, revision string, servers []string, issued int64) string {
	h := hmac.New(sha256.New, dnsStampKey)
	_ = json.NewEncoder(h).Encode([]any{identity, revision, servers, issued})
	return strconv.FormatInt(issued, 10) + "." + hex.EncodeToString(h.Sum(nil))
}

func validDNSStamp(stamp, identity, revision string, servers []string, now time.Time) bool {
	date, _, ok := strings.Cut(stamp, ".")
	issued, err := strconv.ParseInt(date, 10, 64)
	return ok && err == nil && issued <= now.Unix() && issued >= now.Add(-5*time.Minute).Unix() && hmac.Equal([]byte(stamp), []byte(dnsStamp(identity, revision, servers, issued)))
}

// The master writer lock cannot span RestoreInbounds: SyncRules takes it too.
// During that gap the worker fences both files by inode, metadata and contents.
func dnsVote(ctx context.Context, master bool, w io.Writer, scan *bufio.Scanner, op string, prove func() bool, commit func() error) error {
	enc := json.NewEncoder(w)
	locked := false
	defer func() {
		if locked {
			balancer.UnlockMasterConfig()
		}
	}()
	if master {
		locked = balancer.LockProbeConfig(ctx)
		if !locked {
			return errDNSChanged
		}
	}
	if ctx.Err() != nil || commit == nil || prove == nil || op == "" {
		return errDNSChanged
	}
	reply := func(expected string) error {
		if scan.Scan() {
			switch scan.Text() {
			case expected:
				return nil
			case "rolled-back":
				return ErrDNSReverted
			}
		}
		return ErrDNSUnconfirmed
	}
	if enc.Encode("begin") != nil {
		return ErrDNSUnconfirmed
	}
	if err := reply("applied"); err != nil {
		return err
	}
	if locked {
		balancer.UnlockMasterConfig()
		locked = false
	}
	abort := func() error {
		if enc.Encode("abort") == nil && scan.Scan() && scan.Text() == "rolled-back" {
			return ErrDNSReverted
		}
		return ErrDNSUnconfirmed
	}
	ok := ctx.Err() == nil && prove()
	if master {
		locked = balancer.LockProbeConfig(ctx)
	}
	if !ok || ctx.Err() != nil || master && !locked {
		return abort()
	}
	if enc.Encode("check") != nil {
		return ErrDNSUnconfirmed
	}
	if err := reply("verified"); err != nil {
		return err
	}
	if ctx.Err() != nil || commit() != nil {
		return abort()
	}
	// The policy CAS has succeeded. From here a lost acknowledgement is not
	// evidence of rollback. Never issue another vote or replay the callback.
	if enc.Encode(op) != nil {
		return ErrDNSUnconfirmed
	}
	return reply("committed")
}

//go:embed dns_xray.py
var dnsWorker string

// systemd-run expands environment references in command arguments on some
// versions. Carry only the fixed program in argv; all inputs travel on stdin.
func dnsProgram() string {
	web, _, _ := strings.Cut(camoWebProgram, migrationEntry)
	var buf bytes.Buffer
	z := zlib.NewWriter(&buf)
	_, _ = io.WriteString(z, web+"\n"+migrationWorker+"\n"+dnsWorker)
	_ = z.Close()
	return `exec(__import__('zlib').decompress(__import__('base64').b64decode('` + base64.StdEncoding.EncodeToString(buf.Bytes()) + `')))`
}

type XrayDNSTarget struct {
	node                      camoTarget
	ip                        netip.Addr
	identity, expected, guard string
	fingerprint               string
}

func MasterXrayDNS(raw []byte, guard string) XrayDNSTarget {
	return XrayDNSTarget{identity: siteHash([]byte("master:" + guard)), expected: siteHash(raw), guard: guard}
}

func (t XrayDNSTarget) command(ctx context.Context, op string) *exec.Cmd {
	args := []string{"/usr/bin/python3", "-I", "-c", dnsProgram()}
	if op != "" {
		args = append([]string{"systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--property=Type=exec", "--unit=xkit-dns-xray-" + op}, args...)
	}
	if t.node.id == "" {
		return exec.CommandContext(ctx, args[0], args[1:]...)
	}
	for i := range args {
		args[i] = ShellQuote(args[i])
	}
	return t.node.command(ctx, t.ip, "exec "+strings.Join(args, " "))
}

// Never echo an arbitrary line or URL from a remote receipt back to the UI.
func dnsXrayAddress(value string) bool {
	if len(value) > 80 {
		return false
	}
	proto, host, uri := strings.Cut(value, "://")
	if !uri {
		host = value
	} else {
		switch proto {
		case "tcp":
		case "https":
			var ok bool
			host, ok = strings.CutSuffix(host, "/dns-query")
			if !ok {
				return false
			}
		default:
			return false
		}
		if strings.Contains(host, ":") {
			if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
				return false
			}
			host = host[1 : len(host)-1]
		}
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && ip.String() == host
}

func (t XrayDNSTarget) Run(ctx context.Context, a *API, servers []string, stamp string, prove func() bool, commit func() error, journal ...func(store.ExitDNSProof, string) error) ([]string, string, error) {
	var prepare func(store.ExitDNSProof, string) error
	if len(journal) > 1 {
		return nil, "", errDNSChanged
	}
	if len(journal) == 1 {
		prepare = journal[0]
	}
	if t.identity == "" || t.expected == "" || (t.node.id == "") != (t.guard != "") || len(servers) < 1 || len(servers) > 3 || len(stamp) > 128 || (commit == nil) != (stamp == "") {
		return nil, "", errDNSChanged
	}
	for _, x := range servers {
		if !dnsXrayAddress(x) {
			return nil, "", errDNSChanged
		}
	}
	op := ""
	if commit != nil {
		op = rand.Text()
	}
	cmd := t.command(ctx, op)
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, "", errDNSChanged
	}
	defer input.Close()
	// Cancel an outstanding vote too. A systemd child may keep stdout open
	// after the launcher dies; do not make it wait for the full input timeout.
	stopClose := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer stopClose()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", errDNSChanged
	}
	if n := t.node; n.id != "" {
		err = a.startEnabledTarget(ctx, n.id, n.host, n.ssh, cmd.Start)
	} else {
		err = cmd.Start()
	}
	if err != nil {
		return nil, "", errDNSChanged
	}
	scan := bufio.NewScanner(io.LimitReader(output, 8192))
	waited := false
	defer func() {
		if !waited {
			input.Close()
			_ = cmd.Wait()
		}
	}()
	var info struct {
		Previous  []string `json:"previous"`
		Revision  string   `json:"revision"`
		Old       string   `json:"old"`
		Candidate string   `json:"candidate"`
	}
	req := map[string]any{"guard": t.guard, "op": op, "expected": t.expected, "servers": servers}
	if json.NewEncoder(input).Encode(req) != nil || !scan.Scan() || jsonv2.Unmarshal(scan.Bytes(), &info, jsonv2.RejectUnknownMembers(true)) != nil || !siteDigest.MatchString(info.Revision) || len(info.Previous) == 0 || len(info.Previous) > 3 {
		return nil, "", errDNSChanged
	}
	for _, v := range info.Previous {
		if !dnsXrayAddress(v) {
			return nil, "", errDNSChanged
		}
	}
	if op != "" {
		if !validDNSStamp(stamp, t.identity, info.Revision, servers, time.Now()) || !siteDigest.MatchString(info.Old) || !siteDigest.MatchString(info.Candidate) {
			return nil, "", errDNSChanged
		}
		if prepare != nil {
			good, e := t.confirmedDNSGood(a, servers)
			if e != nil {
				return nil, "", errDNSChanged
			}
			proof := store.ExitDNSProof{Op: op, Old: info.Old, Candidate: info.Candidate, Target: t.identity, Fingerprint: t.fingerprint}
			if e = prepare(proof, good); e != nil {
				return nil, "", e
			}
		}
		err = dnsVote(ctx, t.guard != "", input, scan, op, prove, commit)
	}
	input.Close()
	extra := scan.Scan() || scan.Err() != nil
	exit := cmd.Wait()
	waited = true
	if extra || exit != nil {
		if op != "" {
			return nil, "", ErrDNSUnconfirmed
		}
		return nil, "", errDNSChanged
	}
	if op != "" {
		return nil, "", err
	}
	return info.Previous, dnsStamp(t.identity, info.Revision, servers, time.Now().Unix()), nil
}

// AWG changes the effective default without rewriting the dormant Xray
// inbound. Trust a previous MSS only for an inheriting TCP tunnel and only
// after reproducing the entire recorded template with that single change.
func (a *API) dnsInboundParams(id, good string, tp tunnel.Params) tunnel.Params {
	if !tp.MTUSupported() || good == "" {
		return tp
	}
	var saved map[string]any
	dec := json.NewDecoder(strings.NewReader(good))
	dec.UseNumber()
	if !jsontext.Value(good).IsValid() || dec.Decode(&saved) != nil {
		return tp
	}
	in, _ := saved["inbounds"].([]any)
	if len(in) != 1 {
		return tp
	}
	ib, _ := in[0].(map[string]any)
	stream, _ := ib["streamSettings"].(map[string]any)
	opt, _ := stream["sockopt"].(map[string]any)
	value, _ := opt["tcpMaxSeg"].(json.Number)
	mss, err := strconv.Atoi(value.String())
	if err != nil || len(opt) != 1 || mss <= 0 || mss > store.MTUMax || mss == tp.TCPMSS() {
		return tp
	}
	prior := tp
	prior.MTU = mss + tp.TCPHeaderSize()
	var override int
	if prior.MTU < store.MTUMin || prior.MTU > store.MTUMax || a.Store.DB().QueryRow(`SELECT mtu FROM nodes WHERE id=? AND last_good_cfg=?`, id, good).Scan(&override) != nil || override != 0 {
		return tp
	}
	servers, err := a.Store.EffectiveExitDNS(id)
	if err != nil {
		return tp
	}
	want, err := nodeConfig(prior, servers)
	if err != nil || !sameJSON(saved, want) {
		return tp
	}
	return prior
}

func (t XrayDNSTarget) confirmedDNSGood(a *API, servers []string) (string, error) {
	n := t.node
	if n.id == "" {
		return "", nil
	}
	tp := a.paramsFromCfg(n.transport, n.host, n.port, n.config)
	tp.MTU = a.Store.NodeMTU(n.id)
	prior := a.dnsInboundParams(n.id, a.Store.NodeLastGoodCfg(n.id), tp)
	if prior.MTU == tp.MTU {
		return t.dnsGood(a, servers)
	}
	cfg, err := nodeConfig(prior, servers)
	if err != nil {
		return "", errDNSChanged
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	delete(cfg, "dns")
	if err != nil || switchHash(cfg) != t.expected {
		return "", errDNSChanged
	}
	return string(raw), nil
}

// NodeXrayDNS refuses legacy key discovery, multiple DNS answers, AWG and
// hot path overrides: in those cases a stock file does not prove the exit.
func (a *API) NodeXrayDNS(ctx context.Context, id string, client *xray.Client, probe bool) (XrayDNSTarget, error) {
	var zero XrayDNSTarget
	fp, err := a.Store.ExitDNSFingerprint(id)
	if err != nil || id == "" {
		return zero, errDNSChanged
	}
	n, err := a.camoNode(ctx, id)
	if err != nil || client == nil || a.CheckTransportChange(id) != nil || (!camoDomainOK(n.host) && net.ParseIP(n.host) == nil) {
		return zero, errDNSChanged
	}
	good, pending, err := a.siteIntent(ctx, id)
	var awg bool
	if err != nil || pending.ID != "" || a.Store.DB().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=? AND enabled=1)", id).Scan(&awg) != nil || awg {
		return zero, errDNSChanged
	}
	var fields map[string]any
	if jsonv2.Unmarshal([]byte(n.config), &fields) != nil {
		return zero, errDNSChanged
	}
	if key, _ := fields["privateKey"].(string); realityNetwork(n.transport) != "" && key == "" {
		return zero, errDNSChanged
	}
	tp := a.paramsFromCfg(n.transport, n.host, n.port, n.config)
	tp.MTU = a.Store.NodeMTU(id)
	config, err := nodeConfig(a.dnsInboundParams(id, good, tp), nil)
	if err != nil || tp.UUID == "" {
		return zero, errDNSChanged
	}
	delete(config, "dns") // The worker verifies DNS separately against the owner's preview.
	expected := switchHash(config)
	raw, err := a.masterSnapshot()
	live, e := tunnel.ReadMasterOutbound(raw, id)
	want, f := tp.MasterOutbound(id)
	if err != nil || e != nil || f != nil || !sameJSON(live, want) {
		return zero, errDNSChanged
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", n.host)
	if e != nil || len(ips) != 1 || !ips[0].IsGlobalUnicast() || ips[0].Zone() != "" {
		return zero, errDNSChanged
	}
	ip := ips[0].Unmap()
	if ok, e := client.CascadeMatches(ctx, id, live, false); e != nil || !ok {
		return zero, errDNSChanged
	}
	if probe {
		// New authenticated session after the restart, not the existing vote pipe.
		out, e := n.command(ctx, ip, `printf '%s\n' "$SSH_CONNECTION"`).Output()
		_, dst, ok := sshEndpoints(string(out), n.ssh)
		if e != nil || !ok || dst != ip.String() {
			return zero, errDNSChanged
		}
		want["settings"].(map[string]any)["address"] = ip.String()
		if probeSwitch(ctx, want, tp.Transport, n.port) != nil {
			return zero, errDNSChanged
		}
		if ok, e := client.CascadeMatches(ctx, id, live, false); e != nil || !ok {
			return zero, errDNSChanged
		}
	}
	if actual, e := a.Store.ExitDNSFingerprint(id); e != nil || actual != fp {
		return zero, errDNSChanged
	}
	identity := switchHash([]string{n.siteIdentity(good, ip), fp, expected})
	return XrayDNSTarget{node: n, ip: ip, identity: identity, expected: expected, fingerprint: fp}, nil
}

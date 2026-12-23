package nodesapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

type switchWriter func(string, map[string]any, []byte) error

// Locked callbacks never use SQLite or restart services. They run under
// the same master lock as the routing controller and other config editors.
type TransportSwitch struct {
	*API
	ReadLocked        func() ([]byte, error)
	RestoreLocked     func(string, []byte, map[string]any) (bool, error)
	Restart           func(context.Context) error
	Live              func(context.Context, string, map[string]any) bool
	RollbackCandidate func(context.Context, string, map[string]any, tunnel.Params, string) (bool, error)
	probe             func(context.Context, map[string]any, tunnel.Transport, int) error
}

func (a *TransportSwitch) ApplyTransportPlan(req TransportPlan, write switchWriter, baseline func() error) error {
	return a.applySwitch(req, write, baseline, func(ctx context.Context, ob map[string]any) error {
		return probeSwitch(ctx, ob, req.Transport, req.Port)
	})
}

func probeSwitch(ctx context.Context, ob map[string]any, tr tunnel.Transport, port int) error {
	if tr == tunnel.GRPCTLS {
		_, err := CheckGRPCOutbound(ctx, ob, port)
		return err
	}
	_, err := CheckPathOutbound(ctx, ob)
	return err
}

func (a *TransportSwitch) applySwitch(req TransportPlan, write switchWriter, baseline func() error, probe func(context.Context, map[string]any) error) error {
	unlock, err := a.LockNodeChange(req.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if req.Port <= 0 || req.Port > 65535 || req.Transport.PortProtocol() == "" || req.Transport == "awg" || !siteDigest.MatchString(req.Revision) || write == nil || a.RestoreLocked == nil || a.ReadLocked == nil || a.Live == nil || a.Restart == nil {
		return errors.New("неверный план смены транспорта")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 190*time.Second)
	defer cancel()
	p := TransportPlan{ID: req.ID, Transport: req.Transport, Port: req.Port}
	s, err := a.inspectSwitch(ctx, &p)
	if err != nil {
		return err
	}
	if p.Revision != req.Revision || req.Shared443 && !p.Shared443 || !req.Shared443 && !p.Applicable {
		return errors.New("план устарел или порт недоступен; повторите проверку")
	}
	if req.Shared443 {
		if baseline == nil {
			return errors.New("не подтверждена точка возврата на MAIN")
		}
		if err = baseline(); err != nil {
			return err
		}
	}
	n := s.n
	tp := s.switchParams(req.Transport, req.Port, req.Shared443)
	if realityNetwork(string(tp.Transport)) != "" {
		tp.PrivateKey, tp.PublicKey, err = a.genKeys()
		if err != nil {
			return errors.New("не удалось подготовить ключи REALITY")
		}
		tp.ShortID = util.RandomHex(4)
	} else if tp.Transport == tunnel.Hysteria2 {
		tp.Hy2Pass, tp.Hy2Obfs = util.RandomHex(16), util.RandomHex(8)
	}
	ib, err := tp.NodeInbound()
	if err != nil {
		return err
	}
	ob, err := tp.MasterOutbound(n.id)
	if err != nil {
		return err
	}
	next := s.switchTarget(tp)
	add, ok := s.access(tp.Port, tp.Transport)
	if !ok {
		return errors.New("порт защищён UFW")
	}
	old, err := tunnel.ReadMasterOutbound(s.master, n.id)
	if err != nil {
		return errSwitchPending
	}
	j := switchIntent{
		Op: rand.Text(), Node: n.siteIdentity(s.good, s.ip), Old: s.inv.Config,
		Rules: siteHash([]byte(s.inv.Rules)), Page: s.inv.Page, Peer: siteHash([]byte(s.src)),
		Master: switchHash(old), Out: switchHash(ob), Next: siteHash([]byte(next.config)),
		Transport: req.Transport, Port: req.Port, MTU: s.mtu, Share: req.Shared443,
	}
	var master struct{ Outbounds []struct{ Tag string } }
	if json.Unmarshal(s.master, &master) != nil {
		return errSwitchPending
	}
	for i, item := range master.Outbounds {
		if item.Tag == n.id {
			j.Position = i
			break
		}
	}
	body := map[string]any{"op": j.Op, "digest": s.inv.Digest, "old": s.previous, "inbound": ib, "share": req.Shared443, "add": add}
	if !j.valid() || a.CheckTransportChange(n.id) != nil || s.checkPage(ctx) != nil || !a.Live(ctx, n.id, old) {
		return errors.New("состояние ноды изменилось до применения")
	}
	if err = a.changeSwitch(ctx, s, "", j.value()); err != nil {
		return err
	}
	err = a.switchVote(ctx, s, body, &j, ib, ob, next, write, probe)
	// The request deadline and even the final SSH reply are not evidence of
	// abort. Read the operation's receipt with an independent cleanup budget.
	cleanup, stop := context.WithTimeout(context.Background(), 75*time.Second)
	defer stop()
	committed, e := a.resolveSwitch(cleanup, s, j, &next, false)
	if e != nil {
		return errors.Join(err, errSwitchPending)
	}
	if !committed && err == nil {
		return errors.New("нода отменила смену транспорта")
	}
	return err
}

func (s *switchState) switchParams(tr tunnel.Transport, port int, share bool) tunnel.Params {
	tp := tunnel.Params{Host: s.n.host, ExplicitFamily: true, Port: port, Transport: tr, MTU: s.mtu, UUID: s.uuid, SNI: s.sni}
	inheritSite(&tp, s.n.config)
	if share {
		tp.SiteName = strings.ToLower(s.n.host)
		tp.LegacySNI = false
	}
	if realityNetwork(string(tr)) == "" {
		tp.TLSCert = "/etc/letsencrypt/live/" + tp.SNI + "/fullchain.pem"
		tp.TLSKey = "/etc/letsencrypt/live/" + tp.SNI + "/privkey.pem"
	}
	return tp
}

func (s *switchState) switchTarget(tp tunnel.Params) camoTarget {
	tc := map[string]any{"uuid": tp.UUID, "sni": tp.SNI, "transport": tp.Transport, "privateKey": tp.PrivateKey, "publicKey": tp.PublicKey, "shortId": tp.ShortID}
	if tp.Transport == tunnel.Hysteria2 {
		tc["hy2Pass"], tc["hy2Obfs"] = tp.Hy2Pass, tp.Hy2Obfs
	}
	recordSite(tc, tp)
	if s.site && tp.SiteName == "" {
		tc["siteManaged"] = true
	}
	cfg, _ := json.Marshal(tc)
	next := s.n
	next.port, next.transport, next.config = tp.Port, string(tp.Transport), string(cfg)
	return next
}

func sameJSON(x, y any) bool {
	a, e := json.Marshal(x)
	b, f := json.Marshal(y)
	return e == nil && f == nil && bytes.Equal(a, b)
}

func (a *TransportSwitch) switchVote(ctx context.Context, s *switchState, body map[string]any, j *switchIntent, ib, ob map[string]any, next camoTarget, write switchWriter, probe func(context.Context, map[string]any) error) error {
	failed := errors.New("нода не подтвердила смену транспорта")
	current, err := a.currentSwitch(ctx, s, *j)
	if err != nil || switchHash(current) != j.Master {
		return failed
	}
	cmd := s.command(ctx, "apply", j.Transport)
	input, err := cmd.StdinPipe()
	if err != nil {
		return failed
	}
	output, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		input.Close()
		return failed
	}
	scan := bufio.NewScanner(io.LimitReader(output, 3<<20))
	scan.Buffer(nil, 3<<20)
	defer func() {
		input.Close()
		for scan.Scan() {
		}
		cmd.Wait()
	}()
	enc := json.NewEncoder(input)
	if enc.Encode(body) != nil || !scan.Scan() {
		return failed
	}
	var accepted struct{ Config, Digest, Rules string }
	var config struct{ Inbounds []map[string]any }
	if json.Unmarshal(scan.Bytes(), &accepted) != nil || siteHash([]byte(accepted.Config)) != accepted.Digest || !siteDigest.MatchString(accepted.Rules) || json.Unmarshal([]byte(accepted.Config), &config) != nil || len(config.Inbounds) != 1 || !sameJSON(config.Inbounds[0], ib) {
		return failed
	}
	if err = s.checkPage(ctx); err != nil {
		return err
	}
	ready := *j
	ready.Candidate, ready.NewRules = accepted.Digest, accepted.Rules
	if err = a.changeSwitch(ctx, s, j.value(), ready.value()); err != nil {
		return err
	}
	*j = ready
	if write(s.n.id, ob, s.master) != nil {
		return errors.New("мастер не принял исходящий туннель")
	}
	got, e := a.currentSwitch(ctx, s, *j)
	if e != nil || !sameJSON(got, ob) {
		return errors.New("исходящий туннель не подтверждён на мастере")
	}
	got["settings"].(map[string]any)["address"] = s.ip.String()
	if probe(ctx, got) != nil {
		return errors.New("не подтверждена передача HTTPS через новый туннель")
	}
	if s.checkPage(ctx) != nil {
		return errors.New("не подтверждён сайт после смены транспорта")
	}
	if err = a.saveSwitch(ctx, s, *j, next, accepted.Config, false); err != nil {
		return err
	}
	got, e = a.currentSwitch(ctx, s, *j)
	if e != nil || !sameJSON(got, ob) || !a.Live(ctx, s.n.id, got) || enc.Encode(j.Op) != nil {
		return failed
	}
	return nil
}

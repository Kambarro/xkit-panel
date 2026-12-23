package nodesapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
)

//go:embed survey_node.py
var surveyNode string

// scripts/build-panel.sh embeds both probe architectures into the signed panel.
var probeHelpers map[string][]byte

// Use a throwaway certificate pinned by this probe. Never renew a node certificate
// or read the production key as a side effect of a benchmark.
func probeTLS(in map[string]any, name string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	lines := func(kind string, b []byte) []string {
		return strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))), "\n")
	}
	tls := in["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	tls["certificates"] = []any{map[string]any{"certificate": lines("CERTIFICATE", der), "key": lines("PRIVATE KEY", priv)}}
	return fmt.Sprintf("%x", sha256.Sum256(der)), nil
}

// CheckSpareAWG returns the round-trip time of one authenticated control
// exchange, excluding SSH setup and tunnel establishment. No cascade changes.
func (a *API) CheckSpareAWG(ctx context.Context, id, sshHost string, workingPort int, masterIP, nodeIP string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r, _ := a.runPathProbe(ctx, surveyTarget{id: id, host: sshHost, port: workingPort}, "awg", masterIP, nodeIP, true)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !r.OK {
		return 0, errors.New(r.Error)
	}
	return time.Duration(r.RTTMs * float64(time.Millisecond)), nil
}

func (a *API) probePath(parent context.Context, id, sshHost string, workingPort int, cand, masterIP, nodeIP string) (r SurveyResult) {
	r, _ = a.runPathProbe(parent, surveyTarget{id: id, host: sshHost, port: workingPort}, cand, masterIP, nodeIP, false)
	return r
}

func (a *API) runPathProbe(parent context.Context, n surveyTarget, cand, masterIP, nodeIP string, control bool) (r SurveyResult, abort string) {
	size := SurveyPayloadBytes
	if control {
		size = 0
	}
	r.Transport = cand
	master, _ := netip.ParseAddr(masterIP)
	node, _ := netip.ParseAddr(nodeIP)
	valid := func(ip netip.Addr) bool {
		return ip.IsValid() && !ip.Is4In6() && ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback())
	}
	if !valid(master) || !valid(node) || master.Is4() != node.Is4() {
		r.Skipped = true
		r.Error = "Нет подходящей пары IP-адресов для проверки"
		return
	}
	r.Family = "ipv4"
	if node.Is6() {
		r.Family = "ipv6"
	}
	if cand == "awg" && len(probeHelpers) == 0 {
		r.Skipped = true
		r.Error = "Сборка без компонента проверки AmneziaWG"
		return
	}
	ctx, cancel := context.WithTimeout(parent, 38*time.Second)
	defer cancel()
	tp := tunnel.Params{ExplicitFamily: true, Host: nodeIP, Transport: tunnel.Transport(cand), UUID: a.newUUID(), MTU: a.Store.NodeMTU(n.id), SNI: "probe.invalid"}
	switch tp.Transport {
	case tunnel.TCPReality, tunnel.XHTTPReality:
		priv, pub, err := a.genKeys()
		if err != nil || priv == "" || pub == "" {
			r.Error = "Не удалось создать временные ключи"
			return
		}
		tp.PrivateKey, tp.PublicKey, tp.ShortID = priv, pub, util.RandomHex(4)
	case tunnel.Hysteria2:
		tp.Hy2Pass, tp.Hy2Obfs = util.RandomHex(16), util.RandomHex(8)
	}
	var in map[string]any
	var awg amnezia.ClientConfig
	var err error
	if cand == "awg" {
		in, awg, err = awgProbeConfig(tp.MTU)
	} else {
		in, err = tp.NodeInbound()
	}
	if err != nil {
		r.Error = "Не удалось подготовить временный туннель"
		return
	}
	pin := ""
	if tp.Transport == tunnel.WSTLS || tp.Transport == tunnel.Hysteria2 {
		pin, err = probeTLS(in, tp.SNI)
		if err != nil {
			r.Error = "Не удалось создать временный сертификат"
			return
		}
	}
	nonce := util.RandomHex(16)
	// Only the fixed helper goes in argv; one-time credentials go through SSH stdin.
	// Standalone control probes have no survey snapshot.
	if n.ssh == 0 {
		current, err := readSurveyTarget(ctx, a.Store.DB(), n.id)
		if err != nil || current.host != n.host || current.port != n.port {
			r.Error = surveyMessages[surveyChanged]
			return r, surveyChanged
		}
		n = current
	}
	remote := nodeCommand(ctx, n.host, n.ssh, "", "exec python3 -c "+ShellQuote(surveyNode))
	var input io.WriteCloser
	var output io.ReadCloser
	abort = a.startSurveySSH(ctx, n, func() error {
		input, err = remote.StdinPipe()
		if err != nil {
			return err
		}
		output, err = remote.StdoutPipe()
		if err != nil {
			input.Close()
			remote.Stdin.(*os.File).Close()
			return err
		}
		// Give the peer EOF and time to remove its rule before killing a stuck SSH client.
		remote.Cancel = input.Close
		remote.WaitDelay = 6 * time.Second
		return remote.Start()
	})
	if abort != "" {
		r.Error = surveyMessages[abort]
		return
	}
	defer func() {
		input.Close()
		if err := remote.Wait(); err != nil {
			r.OK = false
			switch remote.ProcessState.ExitCode() {
			case 255:
				abort = surveySSH
			case 78:
				// Only the pre-port helper check reports a missing family firewall.
				if abort == "" && tp.Port == 0 {
					r.Skipped = true
					abort = surveyFamilyComponents
				} else if abort == "" {
					abort = surveyComponents
				}
			case 127:
				abort = surveyComponents
			default:
				if tp.Port != 0 {
					r.Error = "Нода не подтвердила завершение проверки"
				}
			}
		}
		if abort != "" {
			r.Error = surveyMessages[abort]
		}
	}()
	if err = json.NewEncoder(input).Encode(map[string]any{"master": masterIP, "node": nodeIP, "inbound": in, "exclude": n.port, "ssh": n.ssh, "nonce": nonce, "size": size}); err != nil {
		r.Error = "Не удалось передать параметры проверки"
		return
	}
	reader := bufio.NewReader(io.LimitReader(output, 64))
	line, readErr := reader.ReadString('\n')
	if line == "unsafe\n" {
		return r, surveyUnsafe
	}
	if line == "unavailable\n" {
		r.Skipped = true
		r.Error = "Адрес проверки недоступен на ноде"
		return
	}
	if cand == "awg" {
		payload := probeHelpers[strings.TrimSpace(line)]
		if readErr != nil || len(payload) == 0 {
			r.Skipped = true
			r.Error = "Не удалось определить поддерживаемую архитектуру ноды"
			return
		}
		_, err = fmt.Fprintf(input, "%d %x\n", len(payload), sha256.Sum256(payload))
		send := true
		if err == nil && control {
			line, err = reader.ReadString('\n')
			if err != nil || (line != "hit\n" && line != "send\n") {
				r.Error = "Нода не подтвердила компонент проверки"
				return
			}
			send = line == "send\n"
		}
		if err == nil && send {
			_, err = input.Write(payload)
		}
		if err != nil {
			r.Error = "Не удалось передать компонент проверки"
			return
		}
		line, readErr = reader.ReadString('\n')
	}
	port, e := strconv.Atoi(strings.TrimSpace(line))
	if readErr == nil && (e != nil || port < 1024 || port > 65535 || port == n.port || port == n.ssh) {
		return r, surveyUnsafe
	}
	if readErr != nil {
		r.Error = "Нода не подготовила временный порт для проверки"
		return
	}
	tp.Port = port
	if cand == "awg" {
		if err = measureAWG(ctx, nodeIP, port, awg, nonce, control, &r); err != nil {
			r.Error = err.Error()
		}
		return
	}
	ob, err := tp.MasterOutbound("check")
	if err != nil {
		r.Error = "Не удалось подготовить тестовый маршрут"
		return
	}
	if pin != "" {
		ob["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["pinnedPeerCertSha256"] = pin
	}
	if err = measureProbe(ctx, ob, nonce, &r); err != nil {
		r.Error = err.Error()
	}
	return
}

func measureProbe(ctx context.Context, ob map[string]any, nonce string, r *SurveyResult) error {
	port, err := FreeTCPPort()
	if err != nil {
		return errors.New("Нет свободного локального порта")
	}
	// The node redirects every request to its own loopback payload, never to the supplied destination.
	in := map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": 1, "network": "tcp"}}
	config, err := json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{ob}})
	if err != nil {
		return errors.New("Ошибка временной конфигурации")
	}
	cmd := exec.CommandContext(ctx, "/usr/local/bin/xray", "run", "-config", "stdin:")
	cmd.Stdin = bytes.NewReader(config)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = append(os.Environ(), "GOMEMLIMIT=48MiB", "GOMAXPROCS=1")
	if err = cmd.Start(); err != nil {
		return errors.New("Не удалось запустить тестовый Xray")
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	addr := "127.0.0.1:" + strconv.Itoa(port)
	var conn net.Conn
	for i := 0; i < 60; i++ {
		conn, err = (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return errors.New("Тестовый Xray не готов")
	}
	return measureStream(ctx, conn, nonce, r)
}

func measureStream(ctx context.Context, conn net.Conn, nonce string, r *SurveyResult) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(25 * time.Second))
	start := time.Now()
	req, _ := http.NewRequest("GET", "http://probe.invalid/"+nonce, nil)
	req.Close = true
	if err := req.Write(conn); err != nil {
		return errors.New("Не удалось начать замер")
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return errors.New("Нет ответа через тестовый транспорт")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength != SurveyPayloadBytes || resp.Header.Get("X-Probe") != nonce {
		return errors.New("Неожиданный ответ при проверке")
	}
	r.RTTMs = time.Since(start).Seconds() * 1000
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || n != SurveyPayloadBytes {
		return errors.New("Тестовые данные получены не полностью")
	}
	r.DownloadMbps = float64(n) * 8 / time.Since(start).Seconds() / 1e6
	r.OK = true
	return nil
}

// The two peers have a private network stack. Neither touches the live cascade.
func awgProbeConfig(mtu int) (map[string]any, amnezia.ClientConfig, error) {
	var cfg amnezia.ClientConfig
	priv, pub, err := amnezia.GenKeyPair()
	if err != nil {
		return nil, cfg, err
	}
	key, peer, err := amnezia.GenKeyPair()
	if err != nil {
		return nil, cfg, err
	}
	params, err := amnezia.GenParams()
	if err != nil {
		return nil, cfg, err
	}
	params.MTU = mtu
	cfg = amnezia.ClientConfig{PrivKey: priv, PeerPubKey: peer, LocalIP: "10.9.0.2", Params: params}
	return map[string]any{"protocol": "awg", "params": params, "key": key, "peer": pub}, cfg, nil
}

func measureAWGInWorker(ctx context.Context, host string, port int, cfg amnezia.ClientConfig, nonce string, control bool, r *SurveyResult) error {
	cfg.Endpoint = net.JoinHostPort(host, strconv.Itoa(port))
	client, err := amnezia.NewClient(cfg)
	if err != nil || client.Start(cfg) != nil {
		return errors.New("Не удалось запустить временный клиент AmneziaWG")
	}
	// This process exits after one reply. Calling Stop here would race a
	// late gVisor WriteNotify against the upstream device's channel close.
	conn, err := client.DialTCP(ctx, "10.9.0.1:8080")
	if err != nil {
		return errors.New("Нет соединения через тестовый AmneziaWG")
	}
	if !control {
		return measureStream(ctx, conn, nonce, r)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	start := time.Now()
	if _, err = fmt.Fprintf(conn, "GET /%s HTTP/1.1\r\nHost: probe.invalid\r\nConnection: close\r\n\r\n", nonce); err != nil {
		return errors.New("Не удалось отправить запрос AmneziaWG")
	}
	// Fixed-size reply: never drain an arbitrary HTTP body on a control probe.
	want := "HTTP/1.1 204 No Content\r\nX-Probe: " + nonce + "\r\nConnection: close\r\n\r\n"
	reply := make([]byte, len(want))
	if _, err = io.ReadFull(conn, reply); err != nil || string(reply) != want {
		return errors.New("Нет контрольного ответа AmneziaWG")
	}
	r.RTTMs = time.Since(start).Seconds() * 1000
	r.OK = true
	return nil
}

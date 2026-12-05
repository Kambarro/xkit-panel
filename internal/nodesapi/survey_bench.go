package nodesapi

// survey_bench.go — замеры для survey транспортов (шаг 2.7, шаг B1): временный
// бенч-сервер на ноде (16 MiB random), curl-замер RTT/скорости через туннель или
// SOCKS AWG-каскада, выбор лучшего транспорта. Ошибки — в результат, не паника.

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// SurveyPayloadBytes — 16 MiB (owner approved; legacy XKIT мерял 8 MiB).
const SurveyPayloadBytes = 16 * 1024 * 1024

// SurveyResult — результат одного кандидата.
type SurveyResult struct {
	Transport    string  `json:"transport"`
	OK           bool    `json:"ok"`
	RTTMs        float64 `json:"rtt_ms"`
	DownloadMbps float64 `json:"download_mbps"`
	Error        string  `json:"error,omitempty"`
}

// bestTransport — лучший РАБОЧИЙ транспорт: максимум download_mbps, при равенстве — меньше RTT.
// Нерабочие кандидаты не участвуют. Пустая строка если рабочих нет.
func BestTransport(results []SurveyResult) string {
	best := ""
	var bestSpeed, bestRTT float64
	for _, r := range results {
		if !r.OK {
			continue
		}
		if best == "" || r.DownloadMbps > bestSpeed || (r.DownloadMbps == bestSpeed && r.RTTMs < bestRTT) {
			best, bestSpeed, bestRTT = r.Transport, r.DownloadMbps, r.RTTMs
		}
	}
	return best
}

func (a *API) StartBenchServer(host string) (int, func(), error) {
	out, err := a.SSH(host, `python3 -c "import socket;s=socket.socket();s.bind(('0.0.0.0',0));print(s.getsockname()[1]);s.close()"`)
	if err != nil {
		return 0, nil, fmt.Errorf("node port pick: %v: %s", err, strings.TrimSpace(out))
	}
	benchPort, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || benchPort < 1024 || benchPort > 65535 {
		return 0, nil, fmt.Errorf("node port pick: некорректный порт %q", strings.TrimSpace(out))
	}
	dir := fmt.Sprintf("/tmp/xkit-survey-%d", benchPort)
	// cleanup регистрируем ДО старта — уберёт даже частично созданные артефакты.
	// УРОК: pkill -f 'http.server PORT' совпадает с командной строкой собственного
	// shell'а (текст паттерна внутри cmd) → убивает свою SSH-сессию. Bracket-трюк
	// '[h]ttp.server' не матчит литерал паттерна, но матчит реальный процесс.
	cleanup := func() {
		cmd := fmt.Sprintf(`pkill -f '[h]ttp.server %d' 2>/dev/null; rm -rf %s; ufw delete allow %d/tcp >/dev/null 2>&1; echo CLEANED`, benchPort, dir, benchPort)
		a.SSH(host, cmd)
	}
	// payload: 16 MiB random (os.urandom), сервер: python3 http.server bind 0.0.0.0
	setup := fmt.Sprintf(`mkdir -p %s && python3 -c "import os;open('%s/payload.bin','wb').write(os.urandom(%d))" && cd %s && (setsid nohup python3 -m http.server %d --bind 0.0.0.0 >/dev/null 2>&1 &) && ufw allow %d/tcp comment 'XKIT:survey-bench' >/dev/null 2>&1; sleep 1; curl -s -o /dev/null -w '%%{http_code}' --max-time 5 http://127.0.0.1:%d/payload.bin -r 0-0`, dir, dir, SurveyPayloadBytes, dir, benchPort, benchPort, benchPort)
	out, err = a.SSH(host, setup)
	if err != nil || (!strings.Contains(out, "206") && !strings.Contains(out, "200")) {
		cleanup()
		return 0, nil, fmt.Errorf("bench server не поднялся: %v: %s", err, strings.TrimSpace(out))
	}
	return benchPort, cleanup, nil
}

// freeTCPPort — случайный свободный порт (net.Listen :0 pattern).
func FreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

func (a *API) MeasureViaSOCKS(host string, benchPort, socksPort int, res *SurveyResult) {
	url := fmt.Sprintf("http://%s:%d/payload.bin", host, benchPort)
	a.CurlBench(url, fmt.Sprintf("127.0.0.1:%d", socksPort), res)
}

func (a *API) CurlBench(url, socksAddr string, res *SurveyResult) {
	args := []string{"-s", "-o", "/dev/null", "--max-time", "30",
		"-w", "%{time_connect} %{time_starttransfer} %{speed_download} %{http_code} %{size_download}", url}
	if socksAddr != "" {
		args = append([]string{"--socks5-hostname", socksAddr}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", args...).Output()
	if err != nil {
		res.Error = "curl: " + err.Error()
		return
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 5 {
		res.Error = "curl output: " + string(out)
		return
	}
	connect, _ := strconv.ParseFloat(fields[0], 64)
	starttransfer, _ := strconv.ParseFloat(fields[1], 64)
	speed, _ := strconv.ParseFloat(fields[2], 64)
	code := fields[3]
	size, _ := strconv.ParseFloat(fields[4], 64)
	if code != "200" {
		res.Error = "http " + code
		return
	}
	if size < SurveyPayloadBytes {
		res.Error = fmt.Sprintf("неполная загрузка: %.0f/%d байт", size, SurveyPayloadBytes)
		return
	}
	res.OK = true
	res.RTTMs = (starttransfer - connect) * 1000
	if res.RTTMs < 0 {
		res.RTTMs = 0
	}
	res.DownloadMbps = speed * 8 / 1e6
}

package nodesapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os/exec"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
)

const SurveyAWGWorker = "--survey-awg-worker"

type awgMeasurement struct {
	Host    string
	Port    int
	Config  amnezia.ClientConfig
	Nonce   string
	Control bool
}

// A late TCP reset can race netTun.Close in a different goroutine. Keep
// disposable clients out of the panel process, including on cancellation.
func measureAWG(ctx context.Context, host string, port int, cfg amnezia.ClientConfig, nonce string, control bool, r *SurveyResult) error {
	unavailable := errors.New("Не удалось запустить временный клиент AmneziaWG")
	data, err := json.Marshal(awgMeasurement{host, port, cfg, nonce, control})
	if err != nil {
		return unavailable
	}
	// Re-execute the exact running binary. Keys never enter argv, environment,
	// a named file or logs. CommandContext kills and reaps only this worker.
	cmd := exec.CommandContext(ctx, "/proc/self/exe", SurveyAWGWorker)
	cmd.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=64MiB"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Stdin = bytes.NewReader(data)
	var response bytes.Buffer
	cmd.Stdout = &response
	if cmd.Run() != nil || ctx.Err() != nil {
		return unavailable
	}
	var got SurveyResult
	if json.Unmarshal(response.Bytes(), &got) != nil {
		return unavailable
	}
	if got.Error != "" {
		return errors.New(got.Error)
	}
	if !got.OK || got.RTTMs <= 0 || (!control && got.DownloadMbps <= 0) {
		return unavailable
	}
	r.RTTMs, r.DownloadMbps, r.OK = got.RTTMs, got.DownloadMbps, true
	return nil
}

// RunSurveyAWG runs before opening the panel database or any service. It is
// a one-shot worker: process exit owns the entire temporary userspace stack.
func RunSurveyAWG(in io.Reader, out io.Writer) int {
	var job awgMeasurement
	if json.NewDecoder(io.LimitReader(in, 8192)).Decode(&job) != nil {
		return 2
	}
	ip, err := netip.ParseAddr(job.Host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || job.Port < 1024 || job.Port > 65535 || len(job.Nonce) != 32 {
		return 2
	}
	if _, err := hex.DecodeString(job.Nonce); err != nil {
		return 2
	}
	if job.Config.LocalIP != "10.9.0.2" || job.Config.Params.MTU < 576 || job.Config.Params.MTU > 9000 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 38*time.Second)
	defer cancel()
	var result SurveyResult
	if err := measureAWGInWorker(ctx, job.Host, job.Port, job.Config, job.Nonce, job.Control, &result); err != nil {
		result = SurveyResult{Error: err.Error()}
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 1
	}
	return 0
}

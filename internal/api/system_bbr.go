package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

const defaultBBRConfigPath = "/etc/sysctl.d/99-xkit.conf"

var bbrSysctlLines = []string{
	"net.core.default_qdisc=fq",
	"net.ipv4.tcp_congestion_control=bbr",
	"net.ipv4.ip_forward=1",
	"net.core.rmem_max=16777216",
	"net.core.wmem_max=16777216",
	"net.ipv4.tcp_rmem=4096 87380 16777216",
	"net.ipv4.tcp_wmem=4096 65536 16777216",
}

func bbrConfigPath() string {
	if path := os.Getenv("XKIT_BBR_CONF"); path != "" {
		return path
	}
	return defaultBBRConfigPath
}

func currentCongestionControl() (string, error) {
	out, err := exec.Command("sysctl", "-n", "net.ipv4.tcp_congestion_control").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// applyBBR обновляет только управляемые панелью строки, остальной tuning сохраняет.
func applyBBR(enabled bool) (string, error) {
	path := bbrConfigPath()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	managed := map[string]bool{}
	for _, line := range bbrSysctlLines {
		key, _, _ := strings.Cut(line, "=")
		managed[key] = true
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	kept := lines[:0]
	for _, line := range lines {
		key, _, found := strings.Cut(strings.TrimSpace(line), "=")
		if found && managed[strings.TrimSpace(key)] {
			continue
		}
		kept = append(kept, line)
	}
	if enabled {
		kept = append(kept, bbrSysctlLines...)
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return "", err
	}
	out, err := exec.Command("sysctl", "--system").CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("sysctl --system: %w", err)
	}
	if !enabled {
		offOut, offErr := exec.Command("sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic").CombinedOutput()
		out = append(out, offOut...)
		if offErr != nil {
			return string(out), fmt.Errorf("выключение BBR: %w", offErr)
		}
	}
	return string(out), nil
}

// GET /api/system/bbr → {enabled, congestion_control}; POST {enabled}.
func (s *Server) systemBBR(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if out, err := applyBBR(body.Enabled); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]any{"ok": false, "error": err.Error(), "output": out})
			return
		}
	}
	congestion, err := currentCongestionControl()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, map[string]any{
		"ok":                 true,
		"enabled":            congestion == "bbr",
		"congestion_control": congestion,
	})
}

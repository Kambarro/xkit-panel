package api

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed tools/bench.sh tools/ipregion.sh
var passportScripts embed.FS

type passportJob struct {
	Status string
	Error  string
}

var passportJobs sync.Map
var passportANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func validPassportKind(kind string) bool {
	return kind == "bench" || kind == "ipregion"
}

func passportJobKey(nodeID, kind string) string { return nodeID + "\x00" + kind }

func setPassportJob(key, status, message string) {
	passportJobs.Store(key, &passportJob{Status: status, Error: message})
}

// nodePassport читает сохранённый отчёт или запускает диагностику на ноде.
func (s *Server) nodePassport(w http.ResponseWriter, r *http.Request) {
	var id, kind string
	if r.Method == http.MethodGet {
		id, kind = r.URL.Query().Get("id"), r.URL.Query().Get("kind")
	} else {
		var body struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		id, kind = body.ID, body.Kind
	}
	if id == "" || !validPassportKind(kind) {
		http.Error(w, "id и kind=bench|ipregion обязательны", http.StatusBadRequest)
		return
	}
	var host string
	if err := s.store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, id).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", http.StatusNotFound)
		return
	}
	key := passportJobKey(id, kind)
	if r.Method == http.MethodGet {
		status, message := "idle", ""
		if value, ok := passportJobs.Load(key); ok {
			job := value.(*passportJob)
			status, message = job.Status, job.Error
		}
		output := s.store.PassportResult(id, kind)
		if status == "idle" && output != "" {
			status = "done"
		}
		writeJSON(w, map[string]any{"id": id, "kind": kind, "status": status,
			"saved": output != "", "output": output, "error": message})
		return
	}
	job := &passportJob{Status: "running"}
	if _, loaded := passportJobs.LoadOrStore(key, job); loaded {
		if value, _ := passportJobs.Load(key); value.(*passportJob).Status == "running" {
			writeJSON(w, map[string]any{"id": id, "kind": kind, "status": "running"})
			return
		}
		passportJobs.Store(key, job)
	}
	go s.runPassport(id, kind, host, key)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]any{"id": id, "kind": kind, "status": "running"})
}

func (s *Server) runPassport(id, kind, host, key string) {
	timeout, remoteTimeout, args := 5*time.Minute, "4m", "--yes"
	if kind == "bench" {
		timeout, remoteTimeout, args = 65*time.Minute, "60m", ""
	}
	script, err := passportScripts.ReadFile("tools/" + kind + ".sh")
	if err != nil {
		setPassportJob(key, "error", err.Error())
		return
	}
	encoded := base64.StdEncoding.EncodeToString(script)
	remote := fmt.Sprintf(`tmp=$(mktemp -d /tmp/xkit-passport.XXXXXX) || exit 1
trap 'rm -rf "$tmp"' EXIT
printf %%s '%s' | base64 -d > "$tmp/%s.sh" || exit 1
cd "$tmp" || exit 1
NO_COLOR=1 timeout -k 15s %s bash "./%s.sh" %s`, encoded, kind, remoteTimeout, kind, args)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output, err := s.sshToNodeContext(ctx, host, remote)
	output = cleanPassportOutput(output)
	if err != nil {
		setPassportJob(key, "error", fmt.Sprintf("%v: %s", err, output))
		return
	}
	if err := s.store.SavePassportResult(id, kind, output); err != nil {
		setPassportJob(key, "error", err.Error())
		return
	}
	setPassportJob(key, "done", "")
}

func cleanPassportOutput(output string) string {
	const maxOutput = 4 << 20
	output = passportANSI.ReplaceAllString(output, "")
	output = strings.ReplaceAll(output, "\r", "")
	if len(output) > maxOutput {
		output = output[:maxOutput] + "\n… вывод обрезан до 4 МБ …\n"
	}
	return output
}

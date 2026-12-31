// Package dnssystem manages only a proven static resolv.conf, not Xray or client DNS.
package dnssystem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json/v2"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/systemapi"
	"golang.org/x/sys/unix"
)

//go:embed worker.py
var worker string

const DefaultDB = "/var/lib/xkit-panel/panel.db"

type Request struct {
	Reorder bool     `json:"reorder,omitempty"`
	Action  string   `json:"action"`
	Servers []string `json:"servers"`
	Restore string   `json:"restore"`
	Token   string   `json:"token"`
	Confirm bool     `json:"confirm"`
}

type Response struct {
	Reorder          bool                  `json:"reorder,omitempty"`
	ReorderOnly      bool                  `json:"reorder_only,omitempty"`
	InterfaceManager string                `json:"interface_manager,omitempty"`
	ResolverLimit    int                   `json:"resolver_limit,omitempty"`
	Partial          bool                  `json:"partial,omitempty"`
	Degraded         bool                  `json:"degraded,omitempty"`
	NodesChecked     int                   `json:"nodes_checked,omitempty"`
	Changed          bool                  `json:"changed,omitempty"`
	Owner            string                `json:"owner"`
	Writable         bool                  `json:"writable"`
	Current          []string              `json:"current"`
	Proposed         []string              `json:"proposed,omitempty"`
	State            string                `json:"state"`
	Reason           string                `json:"reason,omitempty"`
	Token            string                `json:"token,omitempty"`
	Previous         bool                  `json:"previous"`
	Original         bool                  `json:"original"`
	UpdatedAt        int64                 `json:"updated_at,omitempty"`
	Remaining        int                   `json:"remaining_seconds,omitempty"`
	Timeout          int                   `json:"timeout_seconds,omitempty"`
	ProbeSeconds     int                   `json:"probe_seconds,omitempty"`
	System           *systemapi.DNSResult  `json:"system,omitempty"`
	Reserve          *systemapi.DNSResult  `json:"reserve,omitempty"`
	Checks           []systemapi.DNSResult `json:"checks,omitempty"`
}

func Failure(reason string) Response {
	return Response{Owner: "unknown", Current: []string{}, State: "error", Reason: reason}
}

func validServers(ips []string) bool {
	if len(ips) < 2 || len(ips) > systemapi.MaxDNSChecks {
		return false
	}
	for i, s := range ips {
		ip, err := netip.ParseAddr(s)
		if err != nil || !acceptable(ip) || ip.String() != s || slices.Contains(ips[:i], s) {
			return false
		}
	}
	return true
}

// Compare the exact field set too: null or an explicit zero value is not omission.
func Decode(body io.Reader) (Request, bool) {
	var r Request
	var fields map[string]any
	b, err := io.ReadAll(io.LimitReader(body, 2049))
	if err != nil || len(b) > 2048 || json.Unmarshal(b, &r, json.RejectUnknownMembers(true)) != nil || json.Unmarshal(b, &fields) != nil {
		return r, false
	}
	switch r.Action {
	case "check", "status":
		return r, len(fields) == 1
	case "preview", "apply":
		n := 2
		if r.Action == "apply" {
			n += 2
			if !r.Confirm || len(r.Token) != 74 {
				return r, false
			}
		}
		if r.Reorder {
			return r, len(fields) == n+1 && validServers(r.Servers) && r.Restore == ""
		}
		return r, len(fields) == n && (validServers(r.Servers) || r.Restore == "previous" || r.Restore == "original")
	case "confirm", "rollback":
		_, err := hex.DecodeString(r.Token)
		return r, len(fields) == 3 && r.Confirm && len(r.Token) == 64 && err == nil
	}
	return r, false
}

// Preview expires on process restart; the actual vote must survive a panel restart.
var previewKey = []byte(rand.Text())

func previewToken(session, stamp string, budget int, expires int64) string {
	m := hmac.New(sha256.New, previewKey)
	m.Write([]byte(session + ":" + stamp + ":" + strconv.Itoa(budget) + ":" + strconv.FormatInt(expires, 10)))
	return strconv.FormatInt(expires, 10) + hex.EncodeToString(m.Sum(nil))
}

// SavedStatus is the Doctor's local read-only comparison. Never launch a
// probe, issue a vote, or attempt to repair a difference on startup.
func SavedStatus(ctx context.Context) Response { return savedStatus(ctx, worker) }

func savedStatus(ctx context.Context, script string) Response {
	if _, err := os.Lstat("/etc/xkit-dns/state"); os.IsNotExist(err) {
		return Response{State: "idle"}
	}
	r, _, _ := runWorker(ctx, script, map[string]any{"action": "status"})
	return r
}

func runWorker(ctx context.Context, script string, args map[string]any) (Response, string, int64) {
	in, err := json.Marshal(args)
	if err != nil {
		return Failure("worker_error"), "", 0
	}
	ctx, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-ISB", "-c", script)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	var result struct {
		Response
		Stamp   string `json:"stamp"`
		UntilNS int64  `json:"until_ns"`
	}
	if err != nil || json.Unmarshal(out, &result) != nil || result.State == "" {
		return Failure("worker_error"), "", 0
	}
	return result.Response, result.Stamp, result.UntilNS
}

// Anchor the worker's absolute deadline after the call; Remaining is rounded for display.
func trialContext(ctx context.Context, untilNS int64) (context.Context, context.CancelFunc) {
	now := time.Now()
	var boot unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || untilNS <= boot.Nano() {
		return context.WithTimeout(ctx, 0)
	}
	return context.WithDeadline(ctx, now.Add(time.Duration(untilNS-boot.Nano())))
}

// NodeCheck probes all enabled domain nodes on their current paths without
// changing health. A failure before the trial can be what we're repairing.
type NodeCheck func(context.Context, int) (total, passed int, err error)

func Execute(ctx context.Context, session string, budget int, req Request, nodes NodeCheck) Response {
	return execute(ctx, worker, session, budget, req, nodes)
}

func (r *Response) checkNodes(ctx context.Context, nodes NodeCheck, expected int, before bool) bool {
	if nodes == nil || interrupted(ctx) {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, 32*time.Second)
	defer cancel()
	total, passed, err := nodes(probe, r.ProbeSeconds)
	if err != nil || interrupted(probe) || passed < 0 || total < passed || expected >= 0 && expected != total {
		return false
	}
	r.NodesChecked = total
	return before || total == passed
}

func execute(ctx context.Context, script, session string, budget int, req Request, nodes NodeCheck) Response {
	if (req.Action == "confirm" || req.Action == "rollback" || req.Action == "apply") && !req.Confirm {
		return Failure("invalid")
	}
	if req.Reorder && (req.Restore != "" || req.Action != "preview" && req.Action != "apply") {
		return Failure("invalid")
	}
	if (req.Action == "preview" || req.Action == "apply") && (req.Restore == "" && !validServers(req.Servers) || req.Restore != "" && (len(req.Servers) != 0 || req.Restore != "original" && req.Restore != "previous")) {
		return Failure("invalid")
	}
	if session == "" {
		return Failure("session")
	}
	var stamp string
	var untilNS int64
	raw := req.Token
	call := func(ctx context.Context, action string) Response {
		if action == "apply" {
			b := make([]byte, 32)
			rand.Read(b)
			raw = hex.EncodeToString(b)
		}
		vote := sha256.Sum256([]byte(session + ":" + raw))
		args := map[string]any{"action": action, "servers": req.Servers, "restore": req.Restore, "reorder": req.Reorder, "stamp": stamp, "vote": hex.EncodeToString(vote[:])}
		if action == "apply" {
			args["source"] = script
		}
		var response Response
		response, stamp, untilNS = runWorker(ctx, script, args)
		response.ProbeSeconds = budget
		return response
	}
	if req.Action == "status" || req.Action == "rollback" {
		return call(ctx, req.Action)
	}
	if budget < 1 || budget > 30 {
		return Failure("budget_unavailable")
	}
	if req.Action == "check" {
		r := call(ctx, "status")
		report := systemapi.CheckServerDNS(ctx)
		r.System = &report.System
		r.Checks = report.Checks
		if r.Writable && len(r.Current) > 1 {
			r.measureReserve(ctx)
		}
		return r
	}
	rollback := func(r Response) Response {
		back := call(context.WithoutCancel(ctx), "rollback")
		if back.State == "rolled_back" {
			back.Reason = "verification_failed"
			if r.Reason == "nodes_unverified" {
				back.Reason = r.Reason
			}
			back.System = r.System
			back.Reserve = r.Reserve
			back.Checks = r.Checks
		}
		return back
	}
	if req.Action == "confirm" {
		r := call(ctx, "vote")
		if r.State != "pending" {
			return r
		}
		trial, cancel := trialContext(ctx, untilNS)
		defer cancel()
		if interrupted(trial) || !r.preflight(trial) || !r.verifyTrial(trial, nodes, -1) {
			return rollback(r)
		}
		confirmed := call(ctx, "confirm")
		if confirmed.State == "confirmed" {
			confirmed.NodesChecked = r.NodesChecked
			confirmed.Degraded = r.Degraded
			confirmed.System = r.System
			confirmed.Reserve = r.Reserve
			confirmed.Checks = r.Checks
			confirmed.Reason = r.Reason
		}
		return confirmed
	}
	if req.Action != "apply" && req.Action != "preview" {
		return Failure("invalid")
	}
	r := call(ctx, "preview")
	if !r.Writable || stamp == "" || len(r.Proposed) == 0 {
		return r
	}
	if req.Restore == "" && (req.Reorder != r.Reorder || !slices.Equal(r.Proposed, req.Servers)) {
		return Failure("stale_preview")
	}
	if req.Action == "apply" {
		if !req.Confirm || len(raw) != 74 {
			return Failure("stale_preview")
		}
		exp, err := strconv.ParseInt(raw[:10], 10, 64)
		if err != nil || time.Now().Unix() >= exp || !hmac.Equal([]byte(raw), []byte(previewToken(session, stamp, budget, exp))) {
			return Failure("stale_preview")
		}
	}
	if len(r.Proposed) > 1 && r.Timeout >= budget {
		r.Reason = "reserve_over_budget"
		if req.Restore == "" && !r.Reorder {
			r.State = "error"
			return r
		}
	}
	if !r.preflight(ctx) {
		r.State = "error"
		if r.Reason != "unsafe_priority" {
			r.Reason = "probe_failed"
		}
		return r
	}
	if req.Action == "preview" {
		r.Token = previewToken(session, stamp, budget, time.Now().Unix()+120)
		r.State = "preview"
		return r
	}
	// Compare immediately before the write, not during a possibly stale preview.
	if !r.checkNodes(ctx, nodes, -1, true) {
		return Failure("nodes_unverified")
	}
	if exp, err := strconv.ParseInt(raw[:10], 10, 64); err != nil || time.Now().Unix() >= exp {
		return Failure("stale_preview")
	}
	applied := call(ctx, "apply")
	if applied.State != "pending" {
		return applied
	}
	trial, cancel := trialContext(ctx, untilNS)
	defer cancel()
	// Go caches resolver settings for five seconds. A premature lookup could
	// succeed through the old servers even though the file has changed.
	select {
	case <-trial.Done():
		return rollback(applied)
	case <-time.After(5100 * time.Millisecond):
	}
	if applied.Reorder != r.Reorder || !slices.Equal(applied.Current, r.Proposed) || !applied.verifyTrial(trial, nodes, r.NodesChecked) {
		return rollback(applied)
	}
	current := call(ctx, "vote")
	if current.State != "pending" || !slices.Equal(current.Current, r.Proposed) {
		return rollback(applied)
	}
	current.NodesChecked = applied.NodesChecked
	current.Degraded = r.Degraded
	current.Token = raw
	current.Reason = applied.Reason
	current.System = applied.System
	current.Reserve = applied.Reserve
	current.Checks = r.Checks
	return current
}

// Package xrayupdate owns the same verified, compensating update transaction
// for local master and SSH-managed nodes. The generated job runs outside the
// panel/SSH cgroup and never invokes an unverified downloaded installer.
package xrayupdate

import (
	_ "embed"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed update.sh
var transaction string

// Options are trusted deployment paths, never fields accepted from HTTP JSON.
// Master overrides LockPath with its DB restore lock; nodes use the binary lock.
type Options struct {
	BinPath     string
	ConfigPath  string
	LockPath    string
	ServiceName string
}

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]*$`)

func Script(version string) (string, error) { return ScriptWithOptions(version, Options{}) }

func ScriptWithOptions(version string, o Options) (string, error) {
	if len(version) > 64 || !versionRE.MatchString(version) {
		return "", fmt.Errorf("invalid Xray version %q: expected X.Y.Z", version)
	}
	if o.BinPath == "" {
		o.BinPath = "/usr/local/bin/xray"
	}
	if o.ConfigPath == "" {
		o.ConfigPath = "/usr/local/etc/xray/config.json"
	}
	if o.LockPath == "" {
		o.LockPath = o.BinPath + ".update.lock"
	}
	if o.ServiceName == "" {
		o.ServiceName = "xray"
	}
	for _, p := range []string{o.BinPath, o.ConfigPath, o.LockPath} {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" || strings.ContainsAny(p, "\x00\r\n") {
			return "", fmt.Errorf("invalid update path %q", p)
		}
	}
	if !serviceRE.MatchString(o.ServiceName) {
		return "", fmt.Errorf("invalid service name")
	}
	body := strings.NewReplacer(
		"@VERSION@", quote(version), "@BINARY@", quote(o.BinPath), "@CONFIG@", quote(o.ConfigPath),
		"@LOCK@", quote(o.LockPath), "@SERVICE@", quote(o.ServiceName), "@FLATTEN@", flattenScript,
	).Replace(transaction)
	// A transient SERVICE, not --scope or nohup, survives panel/SSH termination.
	// Failure to create the independent service occurs before any binary change.
	return "set -euo pipefail\ncommand -v systemd-run >/dev/null || { echo 'independent update service unavailable' >&2; exit 1; }\nexec systemd-run --quiet --wait --pipe --collect --property=Type=exec --unit=\"xkit-xray-update-$(date +%s%N)-$$\" /bin/bash -c " + quote(body) + "\n", nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

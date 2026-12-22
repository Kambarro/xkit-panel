package xrayupdate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

//go:embed flatten.py
var flattenScript string

// PrepareRestore touches only the private staging tree, never the active config.
func PrepareRestore(path, binary string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	tmp := path + ".flat.json"
	cmd := exec.CommandContext(ctx, "python3", "-I", "-", path, tmp)
	cmd.Stdin = strings.NewReader(flattenScript)
	if msg, err := cmd.CombinedOutput(); err != nil {
		if s := strings.TrimSpace(string(msg)); strings.HasPrefix(s, "Xray: ") && len(s) <= 200 {
			return errors.New(s)
		}
		return fmt.Errorf("подготовка конфигурации Xray: %w", err)
	}
	// Xray's parser errors can contain private configuration. Keep them out of restore status.
	if binary != "" {
		if err := exec.CommandContext(ctx, binary, "run", "-test", "-config", tmp).Run(); err != nil {
			return fmt.Errorf("Xray не принял конфигурацию архива: %w", err)
		}
	}
	return os.Rename(tmp, path)
}

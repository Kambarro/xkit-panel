package api

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRetunnelRejectsUnconfirmedProvision(t *testing.T) {
	st := testStoreAPI(t)
	srv, _ := setupAWGTransportFixture(t, st)
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexit 1\n"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if srv.provisionNode(awgRegressionNode, "Test", "DE", "node.example.com", 22, 443, "hysteria2", "root", "", "test-key", 1) {
		t.Fatal("failed installation returned success")
	}
	var count int
	if e := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='node_retunnel' AND severity='ok'`).Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}

package api

import "testing"

func TestDefaultMasterFingerprintFirefox(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "test", "vpn.example.com")
	if srv.master.Fingerprint != "firefox" {
		t.Fatalf("master fingerprint=%q, want firefox", srv.master.Fingerprint)
	}
}

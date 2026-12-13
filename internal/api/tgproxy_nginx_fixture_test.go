package api

// tgproxy_nginx_fixture_test.go — TDD-тесты nginx TG-WEB маршрутизации
// с реальным fixture из install.sh (8443 TLS, 80 ACME, 8081 loopback).
// Тестирует чистые функции без /etc операций.

import (
	"os"
	"strings"
	"testing"
)

// realInstallNginxConf — точный fixture из install.sh (cat > xkit-panel.conf << XEOF).
// SECRET заменён на "abc123def456", DOMAIN на "proxy.example.com", CAMO_DIR на /var/www/camo.
const realInstallNginxConf = `server {
    listen 127.0.0.1:8443 ssl;
    listen 8443 ssl;
    server_name proxy.example.com;
    ssl_certificate /etc/letsencrypt/live/proxy.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/proxy.example.com/privkey.pem;
    root /var/www/camo;
    index index.html;
    location /abc123def456/ {
        proxy_pass http://127.0.0.1:8080/abc123def456/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_intercept_errors on;
        error_page 502 504 = @updating;
    }
    location @updating {
        default_type text/html;
        return 200 '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="3"><title>XKIT — обновление</title><body style="background:#0d1117;color:#e6edf3;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="text-align:center;max-width:42ch;padding:0 1rem"><h2 style="margin:0 0 .5rem;font-weight:600">Панель обновляется…</h2><p style="opacity:.72;margin:0;font-size:.95rem">Страница перезагрузится автоматически.</p><p style="opacity:.45;margin:.4rem 0 0;font-size:.82rem">Updating… this page will reload itself.</p></div></body>';
    }
    location = /abc123def456 { return 301 /abc123def456/; }
    location /sub/ { proxy_pass http://127.0.0.1:8080/sub/; proxy_set_header Host $host; }
    location ~ "^/s[0-9a-f]{12}/" { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; }
    location / { try_files $uri $uri/ /index.html; }
}
server {
    listen 80;
    server_name proxy.example.com;
    root /var/www/camo;
    # ACME challenge для renew (certbot --webroot): должен отдаваться до try_files
    location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }
    location / { try_files $uri $uri/ /index.html; }
}
# plaintext fallback для xray TLS-dispatcher (TLS уже снят, :8443 ssl не примет)
server {
    listen 127.0.0.1:8081;
    server_name proxy.example.com;
    root /var/www/camo;
    index index.html;
    location /abc123def456/ {
        proxy_pass http://127.0.0.1:8080/abc123def456/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_intercept_errors on;
        error_page 502 504 = @updating;
    }
    location @updating {
        default_type text/html;
        return 200 '<!doctype html>...{nested braces}...';
    }
    location = /abc123def456 { return 301 /abc123def456/; }
    location /sub/ { proxy_pass http://127.0.0.1:8080/sub/; proxy_set_header Host $host; }
    location ~ "^/s[0-9a-f]{12}/" { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; }
    location / { try_files $uri $uri/ /index.html; }
}
`

// --- Blocker 1: insertTGWebBlock inserts into BOTH 8443 TLS AND 8081 plaintext ---

func TestInsertTGWebBlockRealFixtureBothServers(t *testing.T) {
	modified := insertTGWebBlock(realInstallNginxConf, "tgslug")

	// TG WEB location must appear in BOTH the 8443 TLS and 8081 plaintext server blocks.
	// Count occurrences of the TG WEB location marker — must be exactly 2 (one per qualifying server).
	locCount := strings.Count(modified, "# XKIT-TGWEB-LOC")
	if locCount != 2 {
		t.Errorf("expected 2 TGWEB-LOC markers (8443+8081), got %d", locCount)
	}

	// The slug location itself must appear twice (once per server block)
	if c := strings.Count(modified, "location ^~ /tgslug/"); c != 2 {
		t.Errorf("expected 2 'location ^~ /tgslug/' (8443+8081), got %d", c)
	}
}

func TestInsertTGWebBlockRealFixtureNotInACME80(t *testing.T) {
	modified := insertTGWebBlock(realInstallNginxConf, "tgslug")

	// The ACME 80 server block must NOT contain the TG WEB location.
	// Extract the 80 server block and check.
	acmeStart := strings.Index(modified, "listen 80;")
	if acmeStart < 0 {
		t.Fatal("ACME 80 server block not found")
	}
	// Find the server block containing listen 80;
	acmeServerStart := strings.LastIndex(modified[:acmeStart], "server {")
	acmeServerEnd := acmeServerStart + findMatchingBrace(modified[acmeServerStart:])
	acmeBlock := modified[acmeServerStart:acmeServerEnd]
	if strings.Contains(acmeBlock, "tgslug") {
		t.Error("TG WEB location must NOT be inserted into ACME 80 server block")
	}
}

func TestInsertTGWebBlockRealFixturePreservesExistingLocations(t *testing.T) {
	modified := insertTGWebBlock(realInstallNginxConf, "tgslug")

	// Panel secret location preserved
	if !strings.Contains(modified, "location /abc123def456/") {
		t.Error("panel secret location /abc123def456/ was removed")
	}
	// @updating preserved (with nested braces)
	if !strings.Contains(modified, "@updating") {
		t.Error("@updating location was removed")
	}
	// /sub/ preserved
	if !strings.Contains(modified, "location /sub/") {
		t.Error("/sub/ location was removed")
	}
	// ACME challenge preserved
	if !strings.Contains(modified, ".well-known/acme-challenge") {
		t.Error("ACME challenge location was removed")
	}
	// camo root preserved
	if !strings.Contains(modified, "root /var/www/camo") {
		t.Error("camo root directive was removed")
	}
	// regex location preserved
	if !strings.Contains(modified, `"^/s[0-9a-f]{12}/"`) {
		t.Error("regex location was removed")
	}
}

func TestInsertTGWebBlockIdempotent(t *testing.T) {
	once := insertTGWebBlock(realInstallNginxConf, "tgslug")
	twice := insertTGWebBlock(once, "tgslug")
	if once != twice {
		t.Error("insertTGWebBlock is not idempotent — second insert changed config")
	}
}

func TestInsertTGWebBlockReplacesOldSlug(t *testing.T) {
	withOld := insertTGWebBlock(realInstallNginxConf, "old-slug")
	withNew := insertTGWebBlock(withOld, "new-slug")
	if strings.Contains(withNew, "old-slug") {
		t.Error("old slug not replaced")
	}
	if c := strings.Count(withNew, "new-slug"); c < 2 {
		t.Errorf("new slug should appear in 2 server blocks, got %d", c)
	}
	// Exactly 2 marker pairs (not 4 from double insert)
	if c := strings.Count(withNew, "# XKIT-TGWEB-LOC"); c != 2 {
		t.Errorf("expected 2 markers after replace, got %d", c)
	}
}

// --- Blocker 1: ensureDecoyServer must NOT duplicate when listen 127.0.0.1:8081 exists ---

func TestEnsureDecoyServerNoDuplicateWithLoopback8081(t *testing.T) {
	// Real fixture already has "listen 127.0.0.1:8081" — ensureDecoyServer must NOT add duplicate
	modified := ensureDecoyServer(realInstallNginxConf)
	if strings.Contains(modified, "XKIT-TGWEB-DECOY") {
		t.Error("ensureDecoyServer added DECOY server when 8081 already exists (listen 127.0.0.1:8081)")
	}
	// Count 8081 listen directives — must remain 1
	if c := strings.Count(modified, ":8081"); c != 1 {
		t.Errorf("expected 1 ':8081' in config, got %d — duplicate added", c)
	}
}

func TestEnsureDecoyServerAddsWhenMissing(t *testing.T) {
	// Config without any 8081 server
	conf := "server {\n    listen 443 ssl;\n    location / { root /var/www/camo; }\n}\n"
	modified := ensureDecoyServer(conf)
	if !strings.Contains(modified, "XKIT-TGWEB-DECOY") {
		t.Error("ensureDecoyServer should add DECOY when 8081 missing")
	}
	if !strings.Contains(modified, "listen 127.0.0.1:8081") {
		t.Error("ensureDecoyServer should add listen 127.0.0.1:8081")
	}
}

// --- Blocker 1: markers must NOT cross-contaminate ---

func TestRemoveTGWebBlockDoesNotTouchDecoy(t *testing.T) {
	// Config without 8081 — ensureDecoyServer will add the DECOY server
	confNo8081 := "server {\n    listen 8443 ssl;\n    location / { root /var/www/camo; }\n}\n"
	withLoc := insertTGWebBlock(confNo8081, "tgslug")
	withDecoy := ensureDecoyServer(withLoc)
	if !strings.Contains(withDecoy, "XKIT-TGWEB-DECOY") {
		t.Fatal("setup: DECOY not present")
	}
	if !strings.Contains(withDecoy, "XKIT-TGWEB-LOC") {
		t.Fatal("setup: LOC not present")
	}

	removed := removeTGWebBlock(withDecoy)
	// LOC removed
	if strings.Contains(removed, "XKIT-TGWEB-LOC") {
		t.Error("removeTGWebBlock left LOC markers")
	}
	// DECOY preserved
	if !strings.Contains(removed, "XKIT-TGWEB-DECOY") {
		t.Error("removeTGWebBlock removed DECOY markers — prefix collision bug")
	}
}

func TestRemoveDecoyServerDoesNotTouchLOC(t *testing.T) {
	withLoc := insertTGWebBlock(realInstallNginxConf, "tgslug")
	withDecoy := ensureDecoyServer(withLoc)

	removed := removeDecoyServer(withDecoy)
	// DECOY removed
	if strings.Contains(removed, "XKIT-TGWEB-DECOY") {
		t.Error("removeDecoyServer left DECOY markers")
	}
	// LOC preserved
	if !strings.Contains(removed, "XKIT-TGWEB-LOC") {
		t.Error("removeDecoyServer removed LOC markers — prefix collision bug")
	}
}

// --- Blocker 1: removeTGWebBlock removes ALL location blocks (not just first) ---

func TestRemoveTGWebBlockRemovesAllLocations(t *testing.T) {
	withLoc := insertTGWebBlock(realInstallNginxConf, "tgslug")
	// Should have 2 LOC markers (8443 + 8081)
	if c := strings.Count(withLoc, "# XKIT-TGWEB-LOC"); c != 2 {
		t.Fatalf("setup: expected 2 LOC markers, got %d", c)
	}

	removed := removeTGWebBlock(withLoc)
	if strings.Contains(removed, "XKIT-TGWEB-LOC") {
		t.Error("removeTGWebBlock did not remove all LOC markers")
	}
	if strings.Contains(removed, "tgslug") {
		t.Error("removeTGWebBlock left slug location")
	}
}

// --- Blocker 1: nested braces in @updating must NOT break parser ---

func TestInsertTGWebBlockHandlesNestedBracesInReturnString(t *testing.T) {
	// The @updating location has return 200 '...{nested}...' — braces in quotes
	// must not affect depth tracking. Verify the 8081 block (which has @updating
	// with nested braces) still gets the TG WEB location.
	modified := insertTGWebBlock(realInstallNginxConf, "tgslug")

	// Find the 8081 server block and verify TG WEB is in it
	idx8081 := strings.Index(modified, "listen 127.0.0.1:8081")
	if idx8081 < 0 {
		t.Fatal("8081 server not found")
	}
	serverStart := strings.LastIndex(modified[:idx8081], "server {")
	serverEnd := serverStart + findMatchingBrace(modified[serverStart:])
	block8081 := modified[serverStart:serverEnd]
	if !strings.Contains(block8081, "tgslug") {
		t.Error("TG WEB location not inserted into 8081 server block — nested braces may have broken brace matching")
	}
}

// --- Blocker 1: writeNginxConfTransactionally with seam ---

func TestWriteNginxConfTransactionallyRollbackOnNginxTestFail(t *testing.T) {
	tmp := t.TempDir()
	confPath := tmp + "/xkit-panel.conf"
	orig := []byte("server {\n    listen 443;\n}\n")
	if err := os.WriteFile(confPath, orig, 0644); err != nil {
		t.Fatal(err)
	}

	// run seam: nginx -t fails
	var runCalls [][]string
	run := func(args ...string) error {
		runCalls = append(runCalls, args)
		if args[0] == "nginx" && args[1] == "-t" {
			return errFake("nginx -t failed: syntax error")
		}
		return nil
	}

	err := writeNginxConfTransactionallySeam(confPath, orig, "server {\n    listen 443;\n    # BAD\n}\n", run)
	if err == nil {
		t.Fatal("expected error on nginx -t failure")
	}
	if !strings.Contains(err.Error(), "nginx -t") {
		t.Errorf("error should mention nginx -t, got: %v", err)
	}

	// Config must be rolled back to original
	after, _ := os.ReadFile(confPath)
	if string(after) != string(orig) {
		t.Error("config was not rolled back after nginx -t failure")
	}
}

func TestWriteNginxConfTransactionallyRollbackOnReloadFail(t *testing.T) {
	tmp := t.TempDir()
	confPath := tmp + "/xkit-panel.conf"
	orig := []byte("server {\n    listen 443;\n}\n")
	os.WriteFile(confPath, orig, 0644)

	run := func(args ...string) error {
		if args[0] == "systemctl" && args[1] == "reload" {
			return errFake("reload failed")
		}
		return nil // nginx -t passes
	}

	err := writeNginxConfTransactionallySeam(confPath, orig, "server {\n    listen 443;\n    # new\n}\n", run)
	if err == nil {
		t.Fatal("expected error on reload failure")
	}

	after, _ := os.ReadFile(confPath)
	if string(after) != string(orig) {
		t.Error("config was not rolled back after reload failure")
	}
}

func TestWriteNginxConfTransactionallySuccess(t *testing.T) {
	tmp := t.TempDir()
	confPath := tmp + "/xkit-panel.conf"
	orig := []byte("server {\n    listen 443;\n}\n")
	os.WriteFile(confPath, orig, 0644)

	modified := "server {\n    listen 443;\n    # tgweb\n}\n"
	run := func(args ...string) error { return nil }

	err := writeNginxConfTransactionallySeam(confPath, orig, modified, run)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	after, _ := os.ReadFile(confPath)
	if string(after) != modified {
		t.Error("config was not written on success")
	}
}

// --- helpers for tests ---

type fakeErr string

func (e fakeErr) Error() string { return string(e) }
func errFake(msg string) error  { return fakeErr(msg) }

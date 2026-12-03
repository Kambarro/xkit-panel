package api

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestEnsureNodeTLSCertReportsDNSFailure(t *testing.T) {
	calls := 0
	err := ensureNodeTLSCert("new.example", func(string) (string, error) {
		calls++
		return "TLS_CERT_ERROR: certbot failed", fmt.Errorf("exit 1")
	})
	if err == nil || !strings.Contains(err.Error(), "DNS A/AAAA") || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if err := ensureNodeTLSCert("192.0.2.1", func(string) (string, error) {
		t.Fatal("ssh called for IP instead of DNS domain")
		return "", nil
	}); err == nil {
		t.Fatal("IP SNI accepted for Let's Encrypt")
	}
}

func TestNodeTLSCertScriptIsIdempotentAndValid(t *testing.T) {
	script := nodeTLSCertScript("new.example")
	guard := strings.Index(script, `if [ -s "$cert" ] && [ -s "$key" ]`)
	issue := strings.Index(script, "certbot certonly --nginx")
	if guard < 0 || issue < 0 || guard > issue {
		t.Fatalf("certificate guard must precede issuance:\n%s", script)
	}
	for _, want := range []string{"domain='new.example'", `-d "$domain"`, `fullchain.pem`, `privkey.pem`, "TLS_CERT_OK"} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v: %s", err, out)
	}
}

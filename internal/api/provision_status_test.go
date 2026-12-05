package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func TestProvisionStatusEndpoint(t *testing.T) {
	id := "node-test-provision"
	provisionSetStep(id, 3, "Конфигурация Xray")
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/nodes/provision-status?id="+id, nil)
	s.provisionStatus(rec, req)
	var status ProvisionStatus
	if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.Step != 3 || status.Total != provisionTotalSteps || status.Name != "Конфигурация Xray" || status.Done {
		t.Fatalf("running status=%#v", status)
	}
	provisionSetError(id, "SSH failed")
	rec = httptest.NewRecorder()
	s.provisionStatus(rec, req)
	if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if !status.Done || status.Error != "SSH failed" || status.Step != 3 {
		t.Fatalf("error status=%#v", status)
	}
	provisionSetDone(id)
	rec = httptest.NewRecorder()
	s.provisionStatus(rec, req)
	if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if !status.Done || status.Error != "" || status.Step != provisionTotalSteps {
		t.Fatalf("done status=%#v", status)
	}
}

func TestProvisionRemoteScriptsBashSyntax(t *testing.T) {
	scripts := map[string]string{
		"firewall": nodeFirewallScript(2222, 443, "tcp"),
		"tls":      nodeTLSCertScript("node.example.com"),
		"fail2ban": securityapi.F2bSetupScript(),
	}
	for name, script := range scripts {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: bash -n: %v: %s", name, err, out)
		}
	}
}

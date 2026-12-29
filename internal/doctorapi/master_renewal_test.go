package doctorapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDoctorRenewalIsSeparate(t *testing.T) {
	a := agentDoctor(t)
	a.Domain = func() string { return "missing.invalid" }
	var cert, renew int
	for _, c := range a.Checks() {
		switch c.ID {
		case "cert":
			cert++
		case "cert_renewal":
			renew++
			if c.Fixable || c.Repairable || c.Status == "ok" || c.Detail == "" {
				t.Fatalf("unsafe or unverified renewal: %+v", c)
			}
		}
	}
	if cert != 1 || renew != 1 {
		t.Fatalf("expiry: %d; renewal: %d", cert, renew)
	}
	w := httptest.NewRecorder()
	a.Fix(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"cert_renewal","confirm":true}`)))
	if strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal("automatic renewal reconfiguration must be denied")
	}
}

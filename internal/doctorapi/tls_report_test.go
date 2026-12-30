package doctorapi

import "testing"

func TestTLSOfferPrivacy(t *testing.T) {
	row := Check{ID: "cert_renewal", Key: "test", Stamp: "opaque", Domain: "panel.example.org", Fixable: true, FixLabel: "test", TLSTemplate: true, TLSMethod: true, TLSHook: true, TLSTimer: true, TLSWebroot: true}
	m := map[string]any{"doctor_checks": []Check{row}}
	sanitizeReport(m)
	c := m["doctor_checks"].([]Check)[0]
	if c.Key != "" || c.Domain != "" || c.Stamp != "" || c.Fixable || c.FixLabel != "" || c.TLSTemplate || c.TLSMethod || c.TLSHook || c.TLSTimer || c.TLSWebroot {
		t.Fatal("TLS consent leaked into shared report")
	}
}

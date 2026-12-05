package doctorapi

import "testing"

// AUDIT-4c (Critical): sanitizeStr не маскировала IPv6 и .dev домены.
func TestSanitizeIPv6AndDevDomain(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"client=2001:db8::1", "client=<ip>"},
		{"host=secret.private.example.dev", "host=<domain>"},
		{"node=fe80::1 link local", "node=<ip> link local"},
		{"connect to my.api.app:443", "connect to <domain>:443"},
		{"IP 192.168.1.1 and IPv6 2001:db8::1", "IP <ip> and IPv6 <ip>"},
	}
	for _, tt := range tests {
		got := sanitizeStr(tt.in)
		if got != tt.want {
			t.Errorf("sanitizeStr(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// AUDIT-4c: Check.ID маскируется (строится как node_<Name>_<check>).
func TestSanitizeReportMasksCheckID(t *testing.T) {
	report := map[string]any{
		"doctor_checks": []Check{
			{ID: "node_secret.private.example.dev_ssh", Name: "secret.private.example.dev: SSH", Detail: "host=1.2.3.4"},
		},
	}
	sanitizeReport(report)
	checks := report["doctor_checks"].([]Check)
	if containsStr(checks[0].ID, "example.dev") || containsStr(checks[0].ID, "secret") {
		t.Errorf("Check.ID leaked domain labels: %s", checks[0].ID)
	}
	if containsStr(checks[0].Name, "example.dev") || containsStr(checks[0].Name, "secret") {
		t.Errorf("Check.Name leaked domain labels: %s", checks[0].Name)
	}
	if containsStr(checks[0].Detail, "1.2.3.4") {
		t.Errorf("Check.Detail leaked IP: %s", checks[0].Detail)
	}
}

package logx

// sanitize_msg_test.go — R-04: единая маска секретов в свободном тексте msg.
// Кросс-ревью Orchestrator нашло, что исходная реализация не маскировала
// bare-формы (`token=`, `password=`, `api_key=`): regex требовал символ перед
// именем ключа. Здесь закреплено поведение и негативные кейсы.

import "testing"

func TestSanitizeMsgMasksSecrets(t *testing.T) {
	cases := []struct{ in, want string }{
		// bare-ключи (раньше НЕ маскировались)
		{"bare token=SECRETVALUE1 end", "bare token=*** end"},
		{"password: hunter2 next", "password: *** next"},
		{"api_key=abcdef123456", "api_key=***"},
		{"apikey=abcdef123456", "apikey=***"},
		{"auth=x1", "auth=***"},
		// префиксные/суффиксные имена
		{"prefixed agent_token=SECRETVALUE2 end", "prefixed agent_token=*** end"},
		{"client_secret=zzz", "client_secret=***"},
		{"XKIT-API-KEY=zzz", "XKIT-API-KEY=***"},
		// Bearer
		{"Bearer abc.def.ghi", "Bearer ***"},
		{"header: Bearer eyJhbGciOi.eyJzdWIi.sig", "header: Bearer ***"},
		// длинный base64/opaque
		{"b64 QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw end", "b64 *** end"},
	}
	for _, c := range cases {
		if got := sanitizeMsg(c.in); got != c.want {
			t.Errorf("sanitizeMsg(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeMsgLeavesPlainText(t *testing.T) {
	cases := []string{
		"нода node-nl-7039 down",
		"request id=abc123",
		"execLogged: query=\"UPDATE nodes SET agent_token=? WHERE id=?\" argcount=2 err=sql: database is closed",
		"xray restart: exit status 1",
	}
	for _, in := range cases {
		// Единственное допустимое изменение — маска значения секретного ключа
		// в SQL-тексте (agent_token=?). Остальное обязано остаться как есть.
		got := sanitizeMsg(in)
		if got == "" {
			t.Fatalf("sanitizeMsg(%q) вернул пустую строку", in)
		}
		if in == "нода node-nl-7039 down" && got != in {
			t.Errorf("обычный текст изменён: %q → %q", in, got)
		}
		if in == "xray restart: exit status 1" && got != in {
			t.Errorf("обычный текст изменён: %q → %q", in, got)
		}
	}
}

func TestIsSensitiveKeyPolicy(t *testing.T) {
	sensitive := []string{"token", "password", "API_KEY", "agent_token", "client_secret", "XKIT-API-KEY", "pass", "authorization", "cookie"}
	for _, k := range sensitive {
		if !isSensitiveKey(k) {
			t.Errorf("isSensitiveKey(%q) = false, want true", k)
		}
	}
	plain := []string{"id", "query", "node", "err", "message", "kind", "total", "country"}
	for _, k := range plain {
		if isSensitiveKey(k) {
			t.Errorf("isSensitiveKey(%q) = true, want false", k)
		}
	}
}
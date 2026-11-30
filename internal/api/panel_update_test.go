package api

import (
	"testing"
	"time"
)

func TestPanelReleaseDownloadTag(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"1.0.1", "v1.0.1"},
		{"v1.0.1", "v1.0.1"},
	} {
		if got := panelReleaseDownloadTag(tc.in); got != tc.want {
			t.Errorf("panelReleaseDownloadTag(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPanelUpdateAsyncBudget(t *testing.T) {
	if panelUpdateDownloadTimeout < 300*time.Second {
		t.Fatalf("download timeout %v меньше 300s", panelUpdateDownloadTimeout)
	}
	if panelRestartDelay < 200*time.Millisecond {
		t.Fatalf("restart после %v не оставляет времени на HTTP-ответ", panelRestartDelay)
	}
}

package bot

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"strings"
	"testing"
)

func TestMenuNoEmptyEnable(t *testing.T) {
	b, _ := setupMenu(t)
	st := b.store
	if _, err := st.DB().Exec(`UPDATE clients SET enabled=0`); err != nil {
		t.Fatal(err)
	}
	c, err := st.GetClient("client@example.org")
	if err != nil || c == nil {
		t.Fatal(err)
	}
	b.SetControl(&Control{HasLinks: func(string, string, string, string) bool { return false }})
	b.SetProvisionCreate(func(context.Context, string) error { return nil })
	b.setClientAccess(t.Context(), 999, c.Email, true, quickStamp(*c))
	if !strings.Contains(b.lastText, "⚠️") {
		t.Fatal("empty subscription reported as enabled")
	}
}

func TestControlSurveyFailureIsPrivate(t *testing.T) {
	b, _ := setupMenu(t)
	b.SetControl(&Control{Compare: func(context.Context, store.Node) nodesapi.SurveyReport {
		return nodesapi.SurveyReport{Error: "diagnostic-marker"}
	}})
	page := b.controlCompare(t.Context(), store.Node{ID: "abc"})
	if strings.Contains(page.text, "diagnostic-marker") || len(page.rows) == 0 {
		t.Fatal("raw diagnostic or no back action")
	}
}

package nodesapi

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestTelegramSSH(t *testing.T) {
	st := provisionFixture(t, `printf '%s ' "$@" > "$TRACE"; exec /bin/cat`)
	n := store.Node{ID: "a", Host: "2001:db8::1", SSHPort: 31234, Enabled: true, Health: "down", TunnelCfg: `{}`}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	c, err := a.TelegramConn(ctx, n.ID, n.Host, n.SSHPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "data" {
		t.Fatal("stream", err)
	}
	raw, err := os.ReadFile(os.Getenv("TRACE"))
	if err != nil {
		t.Fatal(err)
	}
	args := string(raw)
	checkPanelSSH(t, args, "-p 31234", "[2001:db8::1]:31234")
	if strings.Contains(args, " -D ") || !strings.Contains(args, "api.telegram.org") || !strings.Contains(args, "443") {
		t.Fatal("not a dedicated Telegram connection")
	}
	stop()
	if _, err = c.Read(buf); err == nil || os.IsTimeout(err) {
		t.Fatal("not cancelled", err)
	}
	deny := func(host string, port int) {
		t.Helper()
		c, err := a.TelegramConn(t.Context(), n.ID, host, port)
		if err == nil {
			c.Close()
			t.Fatal("unexpected SSH start")
		}
	}
	deny(n.Host, 22)
	deny("no.invalid", 31234)
	deny("bad input", 22)
	if err := st.SetNodeBilling(n.ID, 1, 1, 1, 100); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNodeTraffic(n.ID, 1<<30); err != nil {
		t.Fatal(err)
	}
	deny(n.Host, n.SSHPort)
}

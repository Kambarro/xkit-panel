package api

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Fail after the firewall worker committed, not during the UFW transaction.
type coverFault struct {
	*coverMachine
	afterOpen             func()
	loseTLSAfterProbe     bool
	closed, checked, noop bool
}

func (m *coverFault) inspectWeb(ctx context.Context, port int) (string, string, string) {
	if m.web == "unknown" {
		return "unknown", "", ""
	}
	state, stamp, id := m.coverMachine.inspectWeb(ctx, port)
	if m.loseTLSAfterProbe {
		m.web, m.siteID = "unknown", ""
	}
	return state, stamp, id
}

func (m *coverFault) inspectRules(ctx context.Context, port int) (string, string, string) {
	if m.closed {
		m.checked = true
	}
	return m.coverMachine.inspectRules(ctx, port)
}

func (m *coverFault) updateRules(ctx context.Context, port int, enable bool, stamp, owner string) error {
	if !enable {
		m.closed = true
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || !coverLocked() {
			return errors.New("cleanup without lock or budget")
		}
		if m.noop {
			return nil
		}
	}
	err := m.coverMachine.updateRules(ctx, port, enable, stamp, owner)
	if enable && err == nil {
		m.afterOpen()
	}
	return err
}

func TestCoverCompensation(t *testing.T) {
	for _, path := range []string{"doctor", "enable"} {
		for _, fault := range []string{"absent", "tls", "cancel", "noop", "foreign", "admin", "busy", "binding", "input"} {
			t.Run(path+"/"+fault, func(t *testing.T) {
				s, m, owner := coverFixture(t)
				s.cover.legacy = func() bool { return false }
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var check DoctorCheck
				if path == "doctor" {
					coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(coverGet(t, s, owner))), "applied")
					m.fw, m.ruleID, m.writes = "missing", "", nil
					rows := s.doctorCoverChecks(ctx)
					if len(rows) != 1 || !rows[0].Fixable {
						t.Fatal(rows)
					}
					check = rows[0]
				}
				release, err := panelUpdateAcquireLock()
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				f := &coverFault{coverMachine: m, noop: fault == "noop"}
				s.cover.driver = f
				f.afterOpen = func() {
					m.web, m.siteID = "unknown", ""
					switch fault {
					case "absent":
						m.web = "absent"
					case "cancel":
						cancel()
					case "foreign":
						m.ruleID = newCoverOwner()
					case "admin":
						m.fw, m.ruleID = "allowed", ""
					case "busy":
						m.busy = true
					case "binding":
						if err := s.store.SetSetting(coverSetting, "{}"); err != nil {
							t.Fatal(err)
						}
					case "input":
						if _, err := s.store.DB().Exec(`UPDATE inbounds SET port=15443 WHERE tag='h2'`); err != nil {
							t.Fatal(err)
						}
					}
				}
				if path == "doctor" {
					err = s.repairMasterCheck(ctx, check)
				} else {
					sites := coverRegistry{}
					err = s.enableCover(ctx, sites, s.coverPlan(ctx, "h2", sites))
				}
				writes := strings.Join(m.writes, ",")
				if err == nil || strings.Count(writes, "fw 10443 true") != 1 || strings.Contains(writes, "web 10443 false") {
					t.Fatalf("unsafe rollback: %v %s", err, writes)
				}
				switch fault {
				case "absent", "tls", "cancel":
					if m.fw != "missing" || !f.checked || strings.Count(writes, "fw 10443 false") != 1 {
						t.Fatalf("rule not withdrawn and verified: %s", writes)
					}
				case "noop":
					if !f.checked || err != errCoverManual {
						t.Fatalf("unverified deletion: %v %s", err, writes)
					}
				default:
					if f.closed || err != errCoverManual {
						t.Fatalf("ownership changed: %v %s", err, writes)
					}
				}
			})
		}
	}
}

func TestCoverCompensationFinalSave(t *testing.T) {
	s, m, _ := coverFixture(t)
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	f := &coverFault{coverMachine: m}
	s.cover.driver = f
	f.afterOpen = func() {
		f.loseTLSAfterProbe = true
		if _, err := s.store.DB().Exec(`CREATE TRIGGER reject_final BEFORE UPDATE ON settings WHEN NEW.key='https_covers_v1' AND NEW.value <> '{}' BEGIN SELECT RAISE(ABORT,'final save'); END`); err != nil {
			t.Fatal(err)
		}
	}
	sites := coverRegistry{}
	ctx := t.Context()
	err = s.enableCover(ctx, sites, s.coverPlan(ctx, "h2", sites))
	if err != errCoverManual || m.fw != "missing" || !f.checked || m.web != "unknown" || !sites["h2"].Pending || len(m.writes) != 3 {
		t.Fatalf("final save rollback: %v %v", err, m.writes)
	}
}

func TestCoverLegacyReadback(t *testing.T) {
	mode := os.Getenv("XKIT_LEGACY_NS")
	if mode == "" {
		flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
		if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
			t.Skip(err)
		}
		cmd := exec.CommandContext(t.Context(), "unshare", append(flags, "bash", "-ec", `
mount -t tmpfs tmpfs /etc
mkdir -p /etc/nginx/conf.d
printf '%s' "$1" >/etc/nginx/conf.d/xkit-panel.conf
for mode in 0600 0666; do
    chmod "$mode" /etc/nginx/conf.d/xkit-panel.conf
    XKIT_LEGACY_NS=$mode "$2" -test.run '^TestCoverLegacyReadback$' -test.v
done`, "legacy", renderTLSVhost(t, ""), os.Args[0])...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("legacy readback: %v\n%s", err, out)
		}
		return
	}
	s, m, owner := coverFixture(t)
	s.apiPrefix, s.domain = nginxTestPrefix, nginxTestDomain
	if err := s.store.DeleteInbound("h2"); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if mode == "0600" {
		if rows := s.doctorCoverChecks(ctx); len(rows) != 0 || s.coverPlan(ctx, "", nil).State != "off" {
			t.Fatalf("new installation: %+v", rows)
		}
		return
	}
	s.cover.legacy = func() bool { return true }
	m.web, m.fw, m.ruleID = "legacy", "legacy", "XKIT:camo-hy2-ABC123"
	p := s.coverPlan(ctx, "", nil)
	if !p.Available {
		t.Fatal("legacy fixture unavailable")
	}
	s.cover.legacy = nil
	w := coverHTTP(s, owner, "GET", "?legacy=1", "")
	var view coverView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.State != "unknown" || view.Available || view.Key != "" {
		t.Errorf("unreadable nginx: %+v", view)
	}
	if err := s.closeLegacyCover(ctx, nil, p); err != errCoverManual || len(m.writes) != 1 {
		t.Fatalf("false confirmation: %v %v", err, m.writes)
	}
}

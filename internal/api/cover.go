package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const coverSetting = "https_covers_v1"
const legacyCoverPort = 8443 // DEV.4 installer template; not the port of a new site.
var (
	errCoverChanged = errors.New("Настройки изменились. Проверьте дополнительный сайт заново")
	errCoverManual  = errors.New("Изменение сайта не подтверждено. Проверьте nginx и UFW вручную")
)

// A binding belongs to a specific tag AND port. Never follow a port change
// or infer ownership from an ALLOW, a listener, or a restored DB alone.
type coverRecord struct {
	Port    int    `json:"port"`
	Web     string `json:"web"`
	Rule    string `json:"rule,omitempty"`
	Pending bool   `json:"pending,omitempty"`
}
type coverRegistry map[string]coverRecord

type coverDriver interface {
	checkTarget(context.Context, store.Inbound) bool
	conflict(int) bool
	inspectWeb(context.Context, int) (string, string, string)
	inspectRules(context.Context, int) (string, string, string)
	updateWeb(context.Context, int, bool, string, string) error
	refreshWeb(context.Context, int, string, string) error
	updateRules(context.Context, int, bool, string, string) error
}

type coverControl struct {
	legacy    func() bool // Optional fixture for the legacy vhost.
	inboundMu sync.Mutex  // Serialize edits through withdrawal and the subsequent DB change.
	driver    coverDriver
	mu        sync.Mutex
	offers    map[string]coverOffer
}
type coverOffer struct {
	key, stamp string
	port       int
	enable     bool
	until      time.Time
}
type coverView struct {
	Tag       string `json:"tag"`
	Port      int    `json:"port"`
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	State     string `json:"state"`
	Key       string `json:"key,omitempty"`
}

// All evidence stays on the server. Only coverView is sent over HTTP.
type coverPlan struct {
	coverView
	Web, WebStamp, WebID        string
	Firewall, RuleStamp, RuleID string
	Input                       string
	Binding                     coverRecord
	Live                        bool
}

func (p coverPlan) stamp() string { return firstStamp(p) }
func (p coverPlan) canRepair() bool {
	return p.Enabled && !p.Binding.Pending && p.Live && p.State == "missing" && p.Web == "ready" && p.WebID == p.Binding.Web && p.Firewall == "missing" && p.RuleStamp != ""
}
func (s *Server) coverExpert() bool {
	return s.store != nil && s.store.GetSetting("expert_mode", "") == "1"
}
func (s *Server) readCovers() (coverRegistry, error) {
	if s.store == nil || s.store.DB() == nil {
		return nil, errCoverChanged
	}
	raw, err := s.store.GetSettingChecked(coverSetting, "{}")
	var sites coverRegistry
	if err != nil || json.Unmarshal([]byte(raw), &sites, json.RejectUnknownMembers(true)) != nil || sites == nil {
		return nil, errCoverChanged
	}
	used := make(map[int]bool, len(sites))
	for tag, r := range sites {
		if tag == "" || !coverPort(r.Port) || used[r.Port] || !coverID.MatchString(r.Web) || r.Rule != "" && !coverID.MatchString(r.Rule) {
			return nil, errCoverChanged
		}
		used[r.Port] = true
	}
	return sites, nil
}

func (s *Server) hasLegacyVhost() (bool, error) {
	if s.cover.legacy != nil {
		return s.cover.legacy(), nil
	}
	conf, _, err := panelNginxFile(nginxConfPath)
	if err != nil {
		return false, err
	}
	if _, err := splitNginxAPI(conf, s.apiPrefix, s.domain); err != nil {
		return false, err
	}
	return strings.Contains(conf, "    listen 8443 ssl;"), nil
}

func (s *Server) coverPlan(ctx context.Context, tag string, sites coverRegistry) coverPlan {
	rec, owned := sites[tag]
	p := coverPlan{coverView: coverView{Tag: tag, State: "unknown", Enabled: owned, Port: rec.Port}, Binding: rec}
	d := s.cover.driver
	if ctx.Err() != nil || d == nil {
		return p
	}
	if tag == "" {
		p.Port = legacyCoverPort
		legacy, err := s.hasLegacyVhost()
		if err != nil {
			return p
		}
		if !legacy {
			p.State = "off"
			return p
		}
		ibs, err := s.store.AllInbounds()
		if err != nil {
			return p
		}
		for _, ib := range ibs {
			if ib.Enabled && isHY2SiteInput(&ib) && ib.Port == p.Port {
				return p
			}
		}
	} else {
		ib, err := s.store.GetInbound(tag)
		if err != nil {
			return p
		}
		if !isHY2SiteInput(ib) || !ib.Enabled || ib.Hidden {
			if !owned {
				p.State = "inactive"
			}
			return p
		}
		if owned && rec.Port != ib.Port {
			return p
		}
		p.Port = ib.Port
		p.Input = firstStamp(*ib)
		if p.Port < 1 || p.Port > 65535 {
			return p
		}
		p.Live = d.checkTarget(ctx, *ib)
		if !p.Live && !owned {
			return p
		}
	}
	for other, b := range sites {
		if b.Port == p.Port && other != tag {
			return p
		}
	}
	if d.conflict(p.Port) || ctx.Err() != nil {
		return p
	}
	p.Web, p.WebStamp, p.WebID = d.inspectWeb(ctx, p.Port)
	if p.WebStamp == "" || ctx.Err() != nil {
		return p
	}
	p.Firewall, p.RuleStamp, p.RuleID = d.inspectRules(ctx, p.Port)
	if ctx.Err() != nil || p.RuleStamp == "" {
		return p
	}
	if tag == "" {
		if p.Web != "legacy" {
			return p
		}
		switch p.Firewall {
		case "missing":
			p.State = "off"
		case "legacy":
			p.State = "legacy" // A historical allow is not an enabled static site.
			p.Available = p.RuleID != ""
		}
		return p
	}
	if !owned {
		if p.Web == "legacy" {
			p.State = "legacy"
			return p
		}
		if p.Web == "absent" && (p.Firewall == "missing" || p.Firewall == "allowed") {
			p.State = "off"
			p.Available = true
		}
		return p
	}
	if p.Web != "absent" && (p.Web != "ready" || p.WebID != rec.Web) {
		return p
	}
	switch p.Firewall {
	case "owned":
		if rec.Rule == "" || rec.Rule != p.RuleID {
			return p
		}
	case "allowed", "missing": // External permissions are never adopted or removed.
	default:
		return p
	}
	p.Available = true // Owner can withdraw this publication even if Xray is down.
	if p.Live && p.Web == "ready" && !rec.Pending {
		p.State = "ready"
		if p.Firewall == "missing" {
			p.State = "missing"
		}
	}
	return p
}

func (s *Server) coverPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerSession(w, r) {
		return
	}
	q := r.URL.Query()
	tag := q.Get("tag")
	if !(len(q) == 1 && (len(q["tag"]) == 1 && tag != "" || len(q["legacy"]) == 1 && q.Get("legacy") == "1")) {
		http.Error(w, "Нужен один вход", 400)
		return
	}
	sites, err := s.readCovers()
	if err != nil {
		http.Error(w, errCoverChanged.Error(), 503)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 12*time.Second)
	defer stop()
	p := s.coverPlan(ctx, tag, sites)
	v := p.coverView
	v.Available = v.Available && s.coverExpert()
	if v.Available {
		v.Key = newUUID()
		s.cover.mu.Lock()
		if s.cover.offers == nil {
			s.cover.offers = map[string]coverOffer{}
		}
		for k, o := range s.cover.offers {
			if !time.Now().Before(o.until) {
				delete(s.cover.offers, k)
			}
		}
		s.cover.offers[tag] = coverOffer{v.Key, p.stamp(), v.Port, tag != "" && !v.Enabled, time.Now().Add(5 * time.Minute)}
		s.cover.mu.Unlock()
	}
	writeJSON(w, v)
}

func (s *Server) changeCover(w http.ResponseWriter, r *http.Request) {
	if !s.requireOwnerJSON(w, r) {
		return
	}
	var req struct {
		Tag     string `json:"tag"`
		Port    int    `json:"port"`
		Enabled *bool  `json:"enabled"`
		Confirm bool   `json:"confirm"`
		Key     string `json:"key"`
	}
	if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &req, json.RejectUnknownMembers(true)) != nil || !req.Confirm || req.Enabled == nil || req.Key == "" {
		http.Error(w, "Подтвердите изменение сайта", 400)
		return
	}
	if !s.coverExpert() {
		http.Error(w, "Нужен экспертный режим", 403)
		return
	}
	// The old TLS vhost also proxies the panel. Require the primary origin
	// rather than trusting Host alone: nginx strips the external port.
	if req.Tag == "" && (*req.Enabled || req.Port != legacyCoverPort || !strings.EqualFold(r.Header.Get("Origin"), "https://"+s.domain)) {
		http.Error(w, "Откройте панель через основной HTTPS-вход", 403)
		return
	}
	s.cover.mu.Lock()
	defer s.cover.mu.Unlock()
	offer, ok := s.cover.offers[req.Tag]
	if !ok || offer.port != req.Port || offer.enable != *req.Enabled || offer.key != req.Key || !time.Now().Before(offer.until) {
		http.Error(w, errCoverChanged.Error(), 409)
		return
	}
	label := fmt.Sprintf("Дополнительный HTTPS · TCP %d", req.Port)
	job, msg := s.startMaintenance("@cover", "cover", label, func() error {
		if !s.inboundRepair.TryLock() {
			return errCoverChanged
		}
		defer s.inboundRepair.Unlock()
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		sites, err := s.readCovers()
		if err != nil || !s.coverExpert() {
			return errCoverChanged
		}
		p := s.coverPlan(ctx, req.Tag, sites)
		if !p.Available || p.stamp() != offer.stamp || !time.Now().Before(offer.until) {
			return errCoverChanged
		}
		if req.Tag == "" {
			return s.closeLegacyCover(ctx, sites, p)
		}
		if offer.enable {
			return s.enableCover(ctx, sites, p)
		}
		return s.disableCover(ctx, sites, p)
	})
	if msg != "" {
		http.Error(w, msg, 409)
		return
	}
	delete(s.cover.offers, req.Tag)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]string{"id": "@cover", "kind": "cover", "status": "pending", "job_id": job})
}

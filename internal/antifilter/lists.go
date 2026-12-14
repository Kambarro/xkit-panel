package antifilter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// BlockedLists — наборы для клиентских подписок (clash provider / sing-box rule-set).
// Читаются из ТЕХ ЖЕ файлов, что матчит ядро мастера (active dat + geosite-ru-only)
// — клиент и сервер не спорят о составе.

// BlockedIPText — clash ipcidr payload: строки CIDR.
func (m *Manager) BlockedIPText() (string, error) {
	ps, err := m.blockedPrefixes()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// BlockedIPJSON — sing-box source rule-set {version:1,rules:[{ip_cidr:[…]}]}.
func (m *Manager) BlockedIPJSON() (string, error) {
	ps, err := m.blockedPrefixes()
	if err != nil {
		return "", err
	}
	cidrs := make([]string, 0, len(ps))
	for _, p := range ps {
		cidrs = append(cidrs, p.String())
	}
	b, err := json.Marshal(map[string]any{"version": 1, "rules": []any{map[string]any{"ip_cidr": cidrs}}})
	if err != nil {
		return "", fmt.Errorf("blocked IP rule-set JSON: %w", err)
	}
	return string(b), nil
}

func (m *Manager) blockedPrefixes() ([]netip.Prefix, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.Store.AntifilterStateChecked()
	if err != nil {
		return nil, err
	}
	return m.prefixes.load(filepath.Join(m.AssetDir, activeDatFile(st)), st.Digests["dat"], parseBlocked, true)
}

// BlockedDomains — суффиксы категории RU-BLOCKED из geosite-ru-only.dat.
func (m *Manager) BlockedDomains() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expected string
	if m.Store != nil {
		st, err := m.Store.AntifilterStateChecked()
		if err != nil {
			return nil, err
		}
		expected = st.Digests["geosite"]
	}
	return m.domains.load(filepath.Join(m.AssetDir, GeositeFile), expected, parseDomainSuffixes, true)
}

// One parsed revision per asset. Atomic replacement changes file identity even
// for identical sizes and timestamps. Do not expose the shared slice to callers.
type fileSnapshot[T any] struct {
	sum    string
	mu     sync.Mutex
	info   os.FileInfo
	values []T
}

func parseBlocked(data []byte) ([]netip.Prefix, error) { return ParseDatPrefixes(data, BlockedCode) }
func (s *fileSnapshot[T]) load(path string, expected string, parse func([]byte) ([]T, error), copyOut bool) ([]T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if s.info == nil || !os.SameFile(info, s.info) || info.Size() != s.info.Size() || !info.ModTime().Equal(s.info.ModTime()) {
		data, err := readLimited(f, maxAssetBytes)
		if err != nil {
			return nil, err
		}
		sum := digest(data)
		if expected != "" && sum != expected {
			return nil, fmt.Errorf("%s: SHA-256 mismatch", filepath.Base(path))
		}
		values, err := parse(data)
		if err != nil {
			return nil, err
		}
		s.info, s.values, s.sum = info, values, sum
	}
	if expected != "" && s.sum != expected {
		return nil, fmt.Errorf("%s: SHA-256 mismatch", filepath.Base(path))
	}
	if !copyOut {
		return nil, nil
	}
	return slices.Clone(s.values), nil
}
func parseDomainSuffixes(data []byte) ([]string, error) {
	var list geodata.GeoSiteList
	if err := proto.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	for _, e := range list.Entry {
		if !strings.EqualFold(e.Code, "RU-BLOCKED") {
			continue
		}
		var out []string
		for _, d := range e.Domain {
			// Domain_Domain = суффикс-матч; остальные типы (full/keyword/regex)
			// clash domain-behavior не выражает — пропускаем (IP-слой подстрахует)
			if d.Type == geodata.Domain_Domain {
				if d.Value == "" || strings.ContainsAny(d.Value, " \t\n\r\x00") {
					return nil, fmt.Errorf("некорректный суффикс RU-BLOCKED")
				}
				out = append(out, d.Value)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("RU-BLOCKED без доменных суффиксов для подписки")
		}
		return out, nil
	}
	return nil, fmt.Errorf("категория RU-BLOCKED не найдена")
}

// BlockedDomainText — clash/mihomo domain payload (format:text).
// УРОК (QA AF-BUG-4): голый домен в mihomo domain-behavior = ТОЧНЫЙ матч —
// поддомены (www.youtube.com) утекали в MATCH,DIRECT. Суффикс требует '+.'
// (domain-trie: '+.x' матчит x И *.x). Проверено исходниками mihomo и живым run.
func (m *Manager) BlockedDomainText() (string, error) {
	ds, err := m.BlockedDomains()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, d := range ds {
		if d == "" || strings.HasPrefix(d, "+.") {
			continue
		}
		b.WriteString("+.")
		b.WriteString(d)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// BlockedDomainJSON — sing-box source rule-set {version:1,rules:[{domain_suffix:[…]}]}.
func (m *Manager) BlockedDomainJSON() (string, error) {
	ds, err := m.BlockedDomains()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]any{"version": 1, "rules": []any{map[string]any{"domain_suffix": ds}}})
	if err != nil {
		return "", fmt.Errorf("blocked domains rule-set JSON: %w", err)
	}
	return string(b), nil
}

// ServeBlocked — HTTP-обработчик наборов для подписочных клиентов (без auth:
// путь содержит случайный subId, как сама подписка). kind:
// blocked-domains.txt | blocked-ip.txt | blocked-domains.json | blocked-ip.json.
func (m *Manager) ServeBlocked(w http.ResponseWriter, r *http.Request, kind string) {
	var body string
	var err error
	ct := "text/plain; charset=utf-8"
	switch kind {
	case "blocked-domains.txt":
		body, err = m.BlockedDomainText()
	case "blocked-ip.txt":
		body, err = m.BlockedIPText()
	case "blocked-domains.json":
		body, err = m.BlockedDomainJSON()
		ct = "application/json"
	case "blocked-ip.json":
		body, err = m.BlockedIPJSON()
		ct = "application/json"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	sum := sha256.Sum256([]byte(body))
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=1800")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", ct)
	fmt.Fprint(w, body)
}

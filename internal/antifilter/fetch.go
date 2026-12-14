// Package antifilter — фоновое обновление blocked-списков для режима antifilter.
// ETag-поллинг antifilter.download (30 мин), кеш+backoff, fallback runetfreedom,
// генерация xkit-blocked.dat (geodata-схема 26.11.x — инвариант версии ядра).
package antifilter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Источники (замеры и ETag-механика проверены живьём 2026-11-26, research §1).
// var (не const): тесты подменяют на httptest-сервер.
var (
	URLIPResolve  = "https://antifilter.download/list/ipresolve.lst"
	URLSubnet     = "https://antifilter.download/list/subnet.lst"
	URLCommunity  = "https://community.antifilter.download/list/community.lst"
	URLAllYouNeed = "https://antifilter.download/list/allyouneed.lst"
	// geosite RU-BLOCKED (re:filter+community, содержит youtube/x.com/chatgpt — antifilter domains их НЕ имеет)
	URLGeositeRaw = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geosite/release/geosite-ru-only.dat"
	URLGeositeCDN = "https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geosite@release/geosite-ru-only.dat"
	// fallback IP-dat (охват уже́: ipresolve+subnet+telegram, без /24) — лестница §5.2
	URLFallbackRaw = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/dat/ru-blocked.dat"
	URLFallbackCDN = "https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geoip@release/dat/ru-blocked.dat"
)

// Файлы в asset-каталоге Xray (правила ссылаются через ext:<file>:<code>).
// A/B-чередование dat-файлов: IPSetFactory ядра кеширует matcher по ключу
// file:code (weak cache) — перезапись ТОГО ЖЕ файла не перечитывается без GC.
// Смена имени файла = гарантированный cache MISS = детерминированный hot-reload.
const (
	DatFileA     = "xkit-blocked.dat"
	DatFileB     = "xkit-blocked-2.dat"
	GeositeFile  = "geosite-ru-only.dat"
	FallbackCode = "RU-BLOCKED"
)

// Manager — кеш + поллинг + генерация. Все пути инъектируются (тестируемость).
type Manager struct {
	domains  fileSnapshot[string]
	prefixes fileSnapshot[netip.Prefix]
	CacheDir string // кеш lst (переживает рестарт панели)
	retryDat bool   // только внутри singleflight: кеш lst мог опередить запись dat
	AssetDir string // /usr/local/share/xray — dat для ядра
	Store    *store.Store
	HTTP     *http.Client
	Now      func() time.Time

	mu       sync.Mutex
	backoff  time.Duration // 30м→60м→120м… потолок 6ч (при ошибке источников)
	nextTry  time.Time
	refresh  *refreshCall
	assets   routingAssets
	revision uint64 // published under mu after the refresh commits
}

type refreshCall struct {
	done chan struct{}
	st   store.AntifilterState
	err  error
}

func NewManager(st *store.Store, cacheDir, assetDir string) *Manager {
	return &Manager{
		CacheDir: cacheDir, AssetDir: assetDir, Store: st,
		retryDat: true,
		HTTP:     &http.Client{Timeout: 60 * time.Second},
		Now:      time.Now,
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// lstSource — один polled-файл. name = имя кеша и ключ sanity/ETag.
type lstSource struct {
	name string
	url  string
}

func (m *Manager) lstSources() []lstSource {
	src := []lstSource{
		{"ipresolve", URLIPResolve},
		{"subnet", URLSubnet},
		{"community", URLCommunity},
	}
	if m.Store != nil && m.Store.AntifilterMargin() {
		src = append(src, lstSource{"allyouneed", URLAllYouNeed})
	}
	return src
}

const maxAssetBytes = 64 << 20

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("размер файла превышает %d байт", limit)
	}
	return b, nil
}
func readAsset(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return readLimited(f, maxAssetBytes)
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// fetchETag — GET с If-None-Match. 304 → (nil, etag, nil); 200 → тело.
func (m *Manager) fetchETag(ctx context.Context, url, etag string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, etag, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := readLimited(resp.Body, maxAssetBytes)
	if err != nil {
		return nil, "", err
	}
	return body, resp.Header.Get("ETag"), nil
}

// RefreshNow — принудительный цикл (кнопка UI): сбрасывает backoff.
func (m *Manager) RefreshNow(ctx context.Context) (store.AntifilterState, error) {
	m.mu.Lock()
	m.nextTry = time.Time{}
	m.mu.Unlock()
	return m.Refresh(ctx)
}

// StartLoop — фоновый цикл 30 мин (паттерн probeAllNodes/collectTraffic).
// Первичный Refresh сразу: кеш прошлого запуска применяется без ожидания тика.
func (m *Manager) StartLoop(ctx context.Context, apply func(context.Context) error) {
	go func() {
		var ack routingAck
		m.backgroundRefresh(ctx, &ack, apply)
		t := time.NewTicker(30 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.backgroundRefresh(ctx, &ack, apply)
			}
		}
	}()
}

type routingAssets struct {
	file    string
	ip, geo [32]byte
}

type routingAck struct {
	ok       bool
	revision uint64
}

var errBackoff = errors.New("backoff")

func (m *Manager) backgroundRefresh(ctx context.Context, ack *routingAck, apply func(context.Context) error) {
	st, err := m.Refresh(ctx)
	if err != nil {
		log.Printf("antifilter: обновление: %v", err)
	}
	if (err != nil && !errors.Is(err, errBackoff)) || st.PrefixCount == 0 || apply == nil || ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	rev := m.revision
	m.mu.Unlock()
	if ack.ok && ack.revision == rev {
		return
	}
	if err := apply(ctx); err != nil {
		log.Printf("antifilter: синхронизация правил: %v", err)
		return
	}
	// Ручной refresh во время apply не должен получить подтверждение заочно.
	*ack = routingAck{true, rev}
}

func fileDigest(path string) (sum [32]byte) {
	if data, err := readAsset(path); err == nil {
		return sha256.Sum256(data)
	}
	return sum
}

// Refresh — один цикл обновления (тик 30 мин или принудительно из API).
// Параллельные вызовы ждут активный цикл и получают его результат без повторной загрузки.
func (m *Manager) Refresh(ctx context.Context) (store.AntifilterState, error) {
	m.mu.Lock()
	if call := m.refresh; call != nil {
		m.mu.Unlock()
		select {
		case <-call.done:
			return call.st, call.err
		case <-ctx.Done():
			return m.Store.AntifilterState(), ctx.Err()
		}
	}
	if m.now().Before(m.nextTry) {
		st := m.Store.AntifilterState()
		next := m.nextTry
		m.mu.Unlock()
		return st, fmt.Errorf("%w: следующая попытка через %s", errBackoff, next.Sub(m.now()).Round(time.Minute))
	}
	call := &refreshCall{done: make(chan struct{})}
	m.refresh = call
	m.mu.Unlock()

	st, err := m.refreshCycle(ctx)
	file := activeDatFile(st)
	assets := routingAssets{file, fileDigest(filepath.Join(m.AssetDir, file)), fileDigest(filepath.Join(m.AssetDir, GeositeFile))}
	m.mu.Lock()
	if err == nil && assets != m.assets {
		m.assets = assets
		m.revision++
	}
	call.st, call.err = st, err
	m.refresh = nil
	close(call.done)
	m.mu.Unlock()
	return st, err
}

// refreshCycle — сеть, разбор и файлы только вне мьютекса; состояние локально до коммита.
// Возвращает итоговое состояние; ошибка = все источники недоступны И кеш пуст.
func (m *Manager) refreshCycle(ctx context.Context) (store.AntifilterState, error) {
	st, readStateErr := m.Store.AntifilterStateChecked()
	if readStateErr != nil {
		return store.AntifilterState{}, readStateErr
	}
	if st.DatFile != "" && st.DatFile != DatFileA && st.DatFile != DatFileB {
		return store.AntifilterState{}, fmt.Errorf("invalid antifilter slot")
	}
	previous := st
	previous.ETags = maps.Clone(st.ETags)
	previous.Digests = maps.Clone(st.Digests)
	if st.Digests == nil {
		st.Digests = map[string]string{}
	}
	if st.ETags == nil {
		st.ETags = map[string]string{}
	}
	now := m.now().Unix()

	// Conditional requests require a verified local copy. Take one source-set
	// snapshot so a concurrent margin change cannot mix two configurations.
	var fetchErrs []string
	changed := false
	inputs := m.lstSources()
	var sources []string
	type input struct {
		name   string
		data   []byte
		parsed []netip.Prefix
	}
	var selected []input
	var pending []assetChange
	missingPrevious := false
	for _, src := range inputs {
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		path := m.cachePath(src.name)
		cache, cacheErr := readAsset(path)
		valid := cacheErr == nil && len(cache) > 0 && st.Digests[src.name] != "" && digest(cache) == st.Digests[src.name]
		var prior []netip.Prefix
		if !valid && cacheErr == nil && st.Digests[src.name] == "" {
			prior, cacheErr = ParseCIDRLines(cache)
			valid = cacheErr == nil && checkSourcePrefixes(src.name, prior) == nil
		}
		tag := ""
		if valid && st.Digests[src.name] != "" {
			tag = st.ETags[src.name]
		}
		body, etag, err := m.fetchETag(ctx, src.url, tag)
		if err == nil && body != nil {
			sum := digest(body)
			if !valid || sum != st.Digests[src.name] {
				var ps []netip.Prefix
				ps, err = ParseCIDRLines(body)
				if err == nil {
					err = checkSourcePrefixes(src.name, ps)
				}
				if err == nil && valid {
					if prior == nil {
						prior, err = ParseCIDRLines(cache)
					}
					if err == nil {
						err = checkVolume("IPv4", ipv4Coverage(prior), ipv4Coverage(ps))
					}
				}
				if err == nil {
					if cacheErr != nil && !os.IsNotExist(cacheErr) {
						err = cacheErr
					} else {
						pending = append(pending, assetChange{path, cache, body, os.IsNotExist(cacheErr)})
					}
				}
				if err == nil {
					cache, prior, valid = body, ps, true
					changed = true
					st.Digests[src.name] = sum
				}
			}
			if err == nil {
				st.ETags[src.name] = etag
			}
		}
		if err != nil {
			fetchErrs = append(fetchErrs, src.name+": "+err.Error())
		}
		if !valid {
			if slices.Contains(st.Sources, src.name) {
				missingPrevious = true
				if err == nil {
					fetchErrs = append(fetchErrs, src.name+": нет проверенной копии")
				}
			}
			continue
		}
		selected = append(selected, input{src.name, cache, prior})
		sources = append(sources, src.name)
	}
	if ctx.Err() != nil {
		m.retryDat = true
		return st, ctx.Err()
	}
	active, readErr := readAsset(filepath.Join(m.AssetDir, activeDatFile(st)))
	activeGood := readErr == nil && st.Digests["dat"] != "" && digest(active) == st.Digests["dat"]
	if missingPrevious && st.PrefixCount > 0 {
		m.retryDat = true
	}
	// QA AF-BUG-2: смена margin в ЛЮБУЮ сторону меняет состав юниона — форсируем
	// регенерацию даже при всех-304: применённый набор (st.Sources, переживает
	// рестарт панели) разошёлся с тем, что даёт текущий набор источников+кеш.
	sourcesChanged := (st.Source == "live" || st.Source == "cache") && !sameSourceSet(st.Sources, sources)
	if len(selected) > 0 && !missingPrevious {
		if changed || sourcesChanged || !activeGood || st.Source == "fallback" || m.retryDat {
			m.retryDat = true
			var prefixes []netip.Prefix
			for _, v := range selected {
				ps := v.parsed
				if ps == nil {
					var err error
					ps, err = ParseCIDRLines(v.data)
					if err != nil {
						return st, fmt.Errorf("%s: %w", v.name, err)
					}
				}
				prefixes = append(prefixes, ps...)
			}
			collapsed := Collapse(prefixes)
			data, err := GenerateDat(collapsed)
			if err != nil {
				fetchErrs = append(fetchErrs, "dat: "+err.Error())
			} else if !DatContains(data, BlockedCode) {
				fetchErrs = append(fetchErrs, "dat: invalid generated category")
			} else {
				name, err := m.swapDat(data, st.DatFile)
				if err == nil {
					m.retryDat = false
					if !activeGood || name != st.DatFile {
						st.UpdatedAt = now
					}
					st.Digests["dat"] = digest(data)
					st.DatFile = name
					st.Source = "live"
					if len(fetchErrs) > 0 {
						st.Source = "cache" // часть источников недоступна — набор из кеша
					}
					st.PrefixCount = len(collapsed)
					st.Sources = sources
					if len(fetchErrs) == 0 {
						st.LastFetch = now
						m.resetBackoff()
					}
				} else {
					fetchErrs = append(fetchErrs, "dat write: "+err.Error())
				}
			}
		} else if len(fetchErrs) == 0 {
			st.LastFetch = now // 304: источники проверены, данные не менялись
			m.resetBackoff()
		}
	}

	// 3. Fallback §5.2: antifilter недоступен >24ч (или кеш пуст) → runetfreedom dat.
	needFallback := (len(selected) == 0 && !activeGood) ||
		(st.LastFetch > 0 && now-st.LastFetch > 24*3600 && len(fetchErrs) > 0) ||
		(st.LastFetch == 0 && len(fetchErrs) > 0)
	if needFallback {
		if err := m.applyFallback(ctx, &st, now, previous.DatFile); err != nil {
			fetchErrs = append(fetchErrs, "fallback: "+err.Error())
		}
	}

	// 4. geosite-ru-only.dat (6ч источник, ETag; raw → CDN).
	var geo geoUpdate
	if err := m.refreshGeosite(ctx, &st, now, &geo); err != nil {
		msg := "geosite: " + err.Error()
		fetchErrs = append(fetchErrs, msg)
		if !strings.Contains(st.Error, msg) {
			m.Store.AddEvent("antifilter", "error", msg, "{}")
		}
	}

	// 5. Итог: пустой кеш + все ошибки = режим НЕ включается молча.
	st.Error = strings.Join(fetchErrs, "; ")
	st.Stale = st.LastFetch > 0 && now-st.LastFetch > 48*3600
	m.mu.Lock()
	if len(fetchErrs) > 0 {
		m.backoff = nextBackoff(m.backoff)
		m.nextTry = m.now().Add(m.backoff)
	}
	// Stage fixed-name assets until commit. The IP candidate uses the inactive slot.
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		m.retryDat = true
		return previous, ctx.Err()
	}
	if geo.after != nil {
		pending = append(pending, assetChange{filepath.Join(m.AssetDir, GeositeFile), geo.before, geo.after, geo.before == nil})
	}
	if err := publishAssets(ctx, pending, func() error { return m.Store.SetAntifilterState(st) }); err != nil {
		m.retryDat = true
		return previous, fmt.Errorf("antifilter state commit: %w", err)
	}
	if st.PrefixCount == 0 {
		return st, fmt.Errorf("blocked-список пуст: %s", st.Error)
	}
	return st, nil
}

type assetChange struct {
	path          string
	before, after []byte
	created       bool
}

// Compensate returned errors, including partial publication. A process crash
// still relies on digest verification and a fresh fetch at the next refresh.
func publishAssets(ctx context.Context, changes []assetChange, commit func() error) (err error) {
	written := 0
	defer func() {
		if err == nil {
			return
		}
		for i := written - 1; i >= 0; i-- {
			c := changes[i]
			var restore error
			if c.created {
				restore = os.Remove(c.path)
				if os.IsNotExist(restore) {
					restore = nil
				}
			} else {
				restore = WriteAtomic(c.path, c.before)
			}
			if restore != nil {
				err = errors.Join(err, fmt.Errorf("restore %s: %w", filepath.Base(c.path), restore))
			}
		}
	}()
	for _, c := range changes {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = WriteAtomic(c.path, c.after); err != nil {
			return fmt.Errorf("publish %s: %w", filepath.Base(c.path), err)
		}
		written++
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return commit()
}

func (m *Manager) resetBackoff() {
	m.mu.Lock()
	m.backoff = 0
	m.nextTry = time.Time{}
	m.mu.Unlock()
}

func nextBackoff(cur time.Duration) time.Duration {
	if cur == 0 {
		return 60 * time.Minute
	}
	cur *= 2
	if cur > 6*time.Hour {
		cur = 6 * time.Hour
	}
	return cur
}

func (m *Manager) cachePath(name string) string {
	return filepath.Join(m.CacheDir, name+".lst")
}

// sameSourceSet — равенство наборов имён источников (порядок не важен).
func sameSourceSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			return false
		}
	}
	return true
}

// swapDat — A/B-запись: пишем НЕактивный файл, возвращаем его имя.
// Ядро держит старый matcher до пересборки правила (ext-ссылка меняется на новый файл).
func (m *Manager) swapDat(data []byte, active string) (string, error) {
	if active != "" {
		if old, err := readAsset(filepath.Join(m.AssetDir, active)); err == nil && bytes.Equal(old, data) {
			return active, nil
		}
	}
	next := DatFileA
	if active == DatFileA {
		next = DatFileB
	}
	if err := WriteAtomic(filepath.Join(m.AssetDir, next), data); err != nil {
		return "", err
	}
	return next, nil
}

// ActiveDatFile — имя активного dat для правила (по умолчанию A).
func (m *Manager) ActiveDatFile() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return activeDatFile(m.Store.AntifilterState())
}

func activeDatFile(st store.AntifilterState) string {
	if st.DatFile != "" {
		return st.DatFile
	}
	return DatFileA
}

// applyFallback — runetfreedom ru-blocked.dat → перегенерация в XKIT-BLOCKED.
func (m *Manager) applyFallback(ctx context.Context, st *store.AntifilterState, now int64, committed string) error {
	var data []byte
	var err error
	for _, url := range []string{URLFallbackRaw, URLFallbackCDN} {
		data, _, err = m.fetchETag(ctx, url, "")
		if err == nil && len(data) > 0 {
			break
		}
	}
	if err != nil || len(data) == 0 {
		if err == nil {
			err = fmt.Errorf("пустой ответ")
		}
		return err
	}
	ps, err := ParseDatPrefixes(data, FallbackCode)
	if err != nil {
		return err
	}
	collapsed := Collapse(ps)
	out, err := GenerateDat(collapsed)
	if err != nil {
		return err
	}
	// Never rotate twice during one refresh: the original slot is still live.
	name, err := m.swapDat(out, committed)
	if err != nil {
		return err
	}
	if name != committed || st.Digests["dat"] != digest(out) {
		st.UpdatedAt = now
	}
	st.Digests["dat"] = digest(out)
	st.DatFile = name
	st.Source = "fallback"
	st.PrefixCount = len(collapsed)
	st.Sources = []string{"runetfreedom/ru-blocked"}
	st.FallbackAt = now
	return nil
}

// refreshGeosite — geosite-ru-only.dat по ETag (raw → CDN при ошибке).
type geoUpdate struct{ before, after []byte }

func (m *Manager) refreshGeosite(ctx context.Context, st *store.AntifilterState, now int64, update *geoUpdate) error {
	path := filepath.Join(m.AssetDir, GeositeFile)
	cache, cacheErr := readAsset(path)
	valid := cacheErr == nil && st.Digests["geosite"] != "" && digest(cache) == st.Digests["geosite"]
	tag := ""
	if valid {
		tag = st.ETags["geosite"]
	}
	body, etag, err := m.fetchETag(ctx, URLGeositeRaw, tag)
	if err != nil {
		body, etag, err = m.fetchETag(ctx, URLGeositeCDN, tag)
		if err != nil {
			// Рабочий кеш остаётся источником подписки, но его содержимое проверяем.
			if valid || st.Digests["geosite"] == "" && cacheErr == nil {
				if check := updateGeositeDomains(path, st); check != nil {
					return check
				}
				return fmt.Errorf("используется кеш: %w", err)
			}
			return err
		}
	}
	if body == nil {
		if !valid {
			return fmt.Errorf("304 без проверенной копии GeoSite")
		}
		if st.Domains > 0 {
			return nil
		}
		return updateGeositeDomains(path, st)
	}
	sum := digest(body)
	if valid && sum == st.Digests["geosite"] && st.Domains > 0 {
		st.ETags["geosite"] = etag
		return nil
	}
	count, ok := geositeDomainCount(body)
	if !ok {
		return fmt.Errorf("geosite: нет пригодных доменных суффиксов RU-BLOCKED")
	}
	if cacheErr != nil && !os.IsNotExist(cacheErr) {
		return cacheErr
	}
	if valid {
		if old, ok := geositeDomainCount(cache); ok {
			if err := checkVolume("RU-BLOCKED", uint64(old), uint64(count)); err != nil {
				return err
			}
		}
	}
	update.before, update.after = cache, body
	st.Digests["geosite"] = sum
	st.ETags["geosite"] = etag
	st.GeositeAt = now
	st.Domains = count
	return nil
}

func updateGeositeDomains(path string, st *store.AntifilterState) error {
	data, err := readAsset(path)
	if err != nil {
		return err
	}
	count, ok := geositeDomainCount(data)
	if !ok {
		return fmt.Errorf("кеш geosite без непустой категории RU-BLOCKED")
	}
	st.Domains = count
	return nil
}

// Check the same projection the subscription receives, not raw protobuf length.
func geositeDomainCount(data []byte) (int, bool) {
	domains, err := parseDomainSuffixes(data)
	return len(domains), err == nil && len(domains) > 0
}

// Ready — оба файла на месте (условие включения режима, не молчаливое).
func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.Store.AntifilterState()
	if st.PrefixCount == 0 {
		return false
	}
	ip, geo := filepath.Join(m.AssetDir, activeDatFile(st)), filepath.Join(m.AssetDir, GeositeFile)
	if sum := st.Digests["dat"]; sum != "" {
		if _, err := m.prefixes.load(ip, sum, parseBlocked, false); err != nil {
			return false
		}
	} else if _, err := os.Stat(ip); err != nil {
		return false
	}
	if sum := st.Digests["geosite"]; sum != "" {
		_, err := m.domains.load(geo, sum, parseDomainSuffixes, false)
		return err == nil
	}
	_, err := os.Stat(geo)
	return err == nil
}

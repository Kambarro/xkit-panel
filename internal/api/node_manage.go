package api

// node_manage.go — HTTP-слой управления нодой: перезагрузка, версии и
// обновление xray/агента, health-check. Логика — в internal/nodesapi (шаг 2.7).
//
// POST /api/nodes/reboot {id}
// GET  /api/nodes/versions?id=
// POST /api/nodes/update {id, component, version}
// GET  /api/nodes/check?id=

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

func (s *Server) nodeReboot(w http.ResponseWriter, r *http.Request) { s.nodesAPI().Reboot(w, r) }

func (s *Server) nodeVersions(w http.ResponseWriter, r *http.Request) { s.nodesAPI().Versions(w, r) }

func (s *Server) nodeUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.fleet.gate.TryRLock() {
		http.Error(w, "Идёт общее обновление Xray", 409)
		return
	}
	defer s.fleet.gate.RUnlock()
	s.nodesAPI().Update(w, r)
}

func (s *Server) nodeCheck(w http.ResponseWriter, r *http.Request) { s.nodesAPI().Check(w, r) }

// releasesForNodes — мост api → nodesapi: тип релиза свой у домена, кеш и сеть
// остаются здесь (тесты api подменяют ghCache и не ходят в сеть).
func releasesForNodes(repo string, n int) []nodesapi.Release {
	full := githubReleasesFull(repo, n)
	out := make([]nodesapi.Release, 0, len(full))
	for _, r := range full {
		out = append(out, nodesapi.Release{Tag: r.Tag, Prerelease: r.Prerelease})
	}
	return out
}

// githubRelease — релиз с флагом prerelease (бета).
type githubRelease struct {
	Tag        string `json:"tag"`
	Prerelease bool   `json:"prerelease"`
}

// R-2: кеш релизов GitHub (5 мин) — защита от троттлинга API.
var ghCache struct {
	sync.Mutex
	m map[string]ghCacheEntry
}

type ghCacheEntry struct {
	rels []githubRelease
	ts   time.Time
}

// githubReleasesFull — последние n релизов с prerelease-флагом (бета отдельно).
func githubReleasesFull(repo string, n int) []githubRelease {
	key := fmt.Sprintf("%s:%d", repo, n)
	ghCache.Lock()
	if ghCache.m == nil {
		ghCache.m = map[string]ghCacheEntry{}
	}
	if e, ok := ghCache.m[key]; ok && time.Since(e.ts) < 5*time.Minute {
		ghCache.Unlock()
		return e.rels
	}
	ghCache.Unlock()
	out, err := exec.Command("bash", "-c", fmt.Sprintf("curl -fsSL --max-time 10 'https://api.github.com/repos/%s/releases?per_page=%d' 2>/dev/null", repo, n)).Output()
	if err != nil {
		return nil
	}
	var rel []struct {
		TagName    string `json:"tag_name"`
		Prerelease bool   `json:"prerelease"`
		Draft      bool   `json:"draft"`
	}
	if unmarshalJSONLogged(out, &rel) != nil {
		return nil
	}
	var out2 []githubRelease
	for _, r := range rel {
		if r.Draft {
			continue
		}
		out2 = append(out2, githubRelease{Tag: strings.TrimPrefix(r.TagName, "v"), Prerelease: r.Prerelease})
	}
	ghCache.Lock()
	ghCache.m[key] = ghCacheEntry{rels: out2, ts: time.Now()}
	ghCache.Unlock()
	return out2
}

// githubReleases — только СТАБИЛЬНЫЕ релизы (без бета/prerelease).
func githubReleases(repo string, n int) []string {
	var tags []string
	for _, r := range githubReleasesFull(repo, n+4) {
		if !r.Prerelease {
			tags = append(tags, r.Tag)
			if len(tags) >= n {
				break
			}
		}
	}
	return tags
}

// layout.go — раскладка архива: где backup.Create кладёт каждый ресурс.
// backup.Create хранит файлы по TrimPrefix(абсолютный prod-путь, "/"). DB/tunnel/
// keys зависят от dbPath/DataDir; xray/camo — фиксированные prod-пути (backup
// хардкодит /usr/local/etc/xray/config.json и /var/www/camo-custom). Layout делает
// restore независимым от hardcoded-путей: archive-путь из Layout, dest — из Deps.
package restore

import (
	"path/filepath"
	"strings"
)

// Layout — ожидаемые пути ресурсов внутри архива (как backup.Create их записал).
type Layout struct {
	DB, Xray, Tunnel, CamoDir, Manifest, Restore string
	Keys                                         []string
	AcceptOnlyPrefixes                           []string // TLS и т.п.: принять, не переносить
}

// LayoutOf строит раскладку архива по путям назначения. dbPath — целевая БД
// (archive хранит её по TrimPrefix(dbPath,"/")). Xray/Camo — фиксированные
// prod-пути backup.Create (archive всегда хранит их там).
func LayoutOf(dbPath, dataDir string) Layout {
	dataRel := strings.TrimPrefix(dataDir, "/")
	return Layout{
		DB:       strings.TrimPrefix(dbPath, "/"),
		Xray:     "usr/local/etc/xray/config.json",
		Tunnel:   filepath.Join(dataRel, "tunnel.env"),
		CamoDir:  "var/www/camo-custom",
		Manifest: "MANIFEST.txt",
		Restore:  "RESTORE.txt",
		Keys: []string{
			filepath.Join(dataRel, "node_key"),
			filepath.Join(dataRel, "node_key.pub"),
			filepath.Join(dataRel, "known_hosts"),
		},
		AcceptOnlyPrefixes: []string{"etc/letsencrypt/live/", "etc/xkit-panel/tls/"},
	}
}

// allowed: accept=true → запись разрешена; transfer=true → переносится.
func (l Layout) allowed(name string) (accept, transfer bool) {
	switch name {
	case l.DB, l.Xray, l.Tunnel, l.Manifest, l.Restore:
		return true, true
	}
	for _, k := range l.Keys {
		if name == k {
			return true, true
		}
	}
	if name == l.CamoDir || strings.HasPrefix(name, l.CamoDir+"/") {
		return true, true
	}
	for _, p := range l.AcceptOnlyPrefixes {
		if strings.HasPrefix(name, p) {
			return true, false // TLS: принять, не переносить
		}
	}
	return false, false
}

package panelupdate

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
)

// BuildInfo is embedded at build time, not inferred from a selected UI channel.
type BuildInfo struct {
	Version  string `json:"version"`
	Channel  string `json:"channel"`
	Commit   string `json:"commit"`
	Dirty    bool   `json:"dirty"`
	Protocol int    `json:"protocol"`
}

type SnapshotSpec struct {
	Recovery    bool      `json:"recovery"`
	BinPath     string    `json:"bin"`
	DBPath      string    `json:"db"`
	Dir         string    `json:"dir"`
	Build       BuildInfo `json:"build"`
	ConfigFiles []string  `json:"files"`
}
type SnapshotMember struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Exists bool   `json:"exists"`
}
type SnapshotManifest struct {
	Recovery bool             `json:"recovery,omitempty"`
	Protocol int              `json:"protocol"`
	Created  string           `json:"created_at"`
	Build    BuildInfo        `json:"build"`
	Binary   SnapshotMember   `json:"binary"`
	DB       SnapshotMember   `json:"db"`
	Files    []SnapshotMember `json:"files"`
}

func FileDigest(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func snapshotMember(src, name string) (SnapshotMember, error) {
	m := SnapshotMember{Name: name, Path: src}
	st, e := os.Stat(src)
	if os.IsNotExist(e) {
		return m, nil
	}
	if e != nil {
		return m, e
	}
	if !st.Mode().IsRegular() {
		return m, fmt.Errorf("snapshot member is not a regular file: %s", src)
	}
	m.Exists = true
	m.Mode = uint32(st.Mode().Perm())
	if raw, ok := st.Sys().(*syscall.Stat_t); ok {
		m.UID = int(raw.Uid)
		m.GID = int(raw.Gid)
	}
	return m, nil
}

// CreateSnapshot publishes a complete sealed directory only after all members,
// including a consistent SQLite snapshot, have been written and verified.
func CreateSnapshot(s SnapshotSpec) error {
	return createSnapshot(s, nil)
}

// A site migration must validate offline recovery before rotating an older MAIN.
func createSnapshot(s SnapshotSpec, beforePublish func(string, SnapshotManifest) error) error {
	for _, p := range []string{s.BinPath, s.DBPath, s.Dir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return fmt.Errorf("invalid snapshot path")
		}
	}
	parent := filepath.Dir(s.Dir)
	if e := os.MkdirAll(parent, 0700); e != nil {
		return e
	}
	stage, e := os.MkdirTemp(parent, ".panel-snapshot-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	m := SnapshotManifest{Recovery: s.Recovery, Protocol: 1, Created: time.Now().UTC().Format(time.RFC3339), Build: s.Build}
	m.Binary, e = snapshotMember(s.BinPath, "xkit-panel")
	if e != nil {
		return e
	}
	if !s.Recovery && (!m.Binary.Exists || m.Binary.Mode&0111 == 0) {
		return fmt.Errorf("snapshot requires a working executable")
	}
	if m.Binary.Exists {
		if e = util.CopyFileAtomic(s.BinPath, filepath.Join(stage, m.Binary.Name), os.FileMode(m.Binary.Mode)); e != nil {
			return e
		}
		m.Binary.SHA256, e = FileDigest(filepath.Join(stage, m.Binary.Name))
		if e != nil {
			return e
		}
	}
	m.DB, e = snapshotMember(s.DBPath, "panel.db.snapshot")
	if e != nil {
		return e
	}
	if !m.DB.Exists {
		return fmt.Errorf("snapshot DB missing")
	}
	if e = store.SnapshotFile(s.DBPath, filepath.Join(stage, m.DB.Name)); e != nil {
		return e
	}
	m.DB.SHA256, e = FileDigest(filepath.Join(stage, m.DB.Name))
	if e != nil {
		return e
	}
	if e = os.Mkdir(filepath.Join(stage, "files"), 0700); e != nil {
		return e
	}
	seen := map[string]bool{s.BinPath: true, s.DBPath: true}
	for i, src := range s.ConfigFiles {
		if !filepath.IsAbs(src) {
			return fmt.Errorf("non-absolute config path")
		}
		if seen[src] {
			continue
		}
		seen[src] = true
		member, e := snapshotMember(src, fmt.Sprintf("files/%d", i))
		if e != nil {
			return e
		}
		if member.Exists {
			if e = util.CopyFileAtomic(src, filepath.Join(stage, member.Name), os.FileMode(member.Mode)); e != nil {
				return e
			}
			member.SHA256, e = FileDigest(filepath.Join(stage, member.Name))
			if e != nil {
				return e
			}
		}
		m.Files = append(m.Files, member)
	}
	data, e := json.Marshal(m)
	if e != nil {
		return e
	}
	if e = util.WriteFileAtomic(filepath.Join(stage, "manifest.json"), data, 0600); e != nil {
		return e
	}
	if _, e = VerifySnapshot(stage); e != nil {
		return e
	}
	if beforePublish != nil {
		if err := beforePublish(stage, m); err != nil {
			return err
		}
	}
	previous := s.Dir + fmt.Sprintf(".previous-%d", time.Now().UnixNano())
	moved := false
	if _, e = os.Stat(s.Dir); e == nil {
		if e = os.Rename(s.Dir, previous); e != nil {
			return e
		}
		moved = true
	} else if !os.IsNotExist(e) {
		return e
	}
	if e = os.Rename(stage, s.Dir); e != nil {
		if moved {
			return errors.Join(e, os.Rename(previous, s.Dir))
		}
		return e
	}
	dir, e := os.Open(parent)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

func VerifySnapshot(dir string) (SnapshotManifest, error) {
	var m SnapshotManifest
	data, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return m, e
	}
	if e = json.Unmarshal(data, &m); e != nil {
		return m, e
	}
	if m.Protocol != 1 {
		return m, fmt.Errorf("unknown snapshot protocol")
	}
	for _, member := range append([]SnapshotMember{m.Binary, m.DB}, m.Files...) {
		if !filepath.IsLocal(member.Name) || !filepath.IsAbs(member.Path) {
			return m, fmt.Errorf("unsafe snapshot member path")
		}
		if !member.Exists {
			continue
		}
		sum, e := FileDigest(filepath.Join(dir, member.Name))
		if e != nil {
			return m, e
		}
		if sum != member.SHA256 {
			return m, fmt.Errorf("snapshot checksum mismatch: %s", member.Name)
		}
	}
	if (!m.Binary.Exists && !m.Recovery) || !m.DB.Exists {
		return m, fmt.Errorf("incomplete snapshot")
	}
	db, e := openSnapshotDB(filepath.Join(dir, m.DB.Name))
	if e != nil {
		return m, e
	}
	defer db.Close()
	var check string
	if e = db.QueryRow(`PRAGMA integrity_check`).Scan(&check); e != nil {
		return m, e
	}
	if check != "ok" {
		return m, fmt.Errorf("snapshot DB integrity failure")
	}
	return m, nil
}
func openSnapshotDB(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	return sql.Open("sqlite", u.String()+"?mode=ro&_pragma=busy_timeout(5000)")
}

// RestoreSnapshot is called only by the independent worker while holding the
// shared job lock with the panel stopped. Data restore is an explicit choice.
func RestoreSnapshot(dir, bin, dbpath string, restoreData bool) error {
	m, e := VerifySnapshot(dir)
	if e != nil {
		return e
	}
	copyMember := func(member SnapshotMember, dest string) error {
		if !member.Exists {
			e := os.Remove(dest)
			if os.IsNotExist(e) {
				return nil
			}
			return e
		}
		if e := util.CopyFileAtomic(filepath.Join(dir, member.Name), dest, os.FileMode(member.Mode)); e != nil {
			return e
		}
		return os.Chown(dest, member.UID, member.GID)
	}
	if e = copyMember(m.Binary, bin); e != nil {
		return e
	}
	if !restoreData {
		return nil
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if e = os.Remove(dbpath + suffix); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	if e = copyMember(m.DB, dbpath); e != nil {
		return e
	}
	for _, member := range m.Files {
		if e = copyMember(member, member.Path); e != nil {
			return e
		}
	}
	return nil
}

// CheckDatabase is a read-only compatibility gate; it never guesses schema
// compatibility from file size and never migrates the real DB as a probe.
func CheckDatabase(path string) error {
	db, e := openSnapshotDB(path)
	if e != nil {
		return e
	}
	defer db.Close()
	var check string
	if e = db.QueryRow(`PRAGMA integrity_check`).Scan(&check); e != nil {
		return e
	}
	if check != "ok" {
		return fmt.Errorf("DB integrity check failed")
	}
	actual, e := store.ReadSchema(db)
	if e != nil {
		return e
	}
	expected, e := store.MigrationSchema()
	if e != nil {
		return e
	}
	base, e := store.BaseMigrationSchema()
	if e != nil {
		return e
	}
	for _, table := range []string{"clients", "nodes", "settings", "admins"} {
		if _, ok := actual[table]; !ok {
			return fmt.Errorf("missing panel table %s", table)
		}
	}
	for table, cols := range actual {
		expectedCols, ok := expected[table]
		if !ok {
			return fmt.Errorf("DB schema newer/unknown table %s", table)
		}
		ec := map[string]store.ColInfo{}
		for _, c := range expectedCols {
			ec[c.Name] = c
		}
		ac := map[string]bool{}
		for _, c := range cols {
			ac[c.Name] = true
			x, ok := ec[c.Name]
			if !ok || strings.ToUpper(c.Type) != strings.ToUpper(x.Type) || c.PrimaryKey != x.PrimaryKey || c.NotNull != x.NotNull {
				return fmt.Errorf("incompatible DB column %s.%s", table, c.Name)
			}
		}
		for _, c := range base[table] {
			if !ac[c.Name] {
				return fmt.Errorf("missing base DB column %s.%s", table, c.Name)
			}
		}
	}
	return nil
}

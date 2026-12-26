// Package backup — бэкапы XKIT Panel (настраиваемые, как в XKIT main).
// УРОК XKIT: база = источник правды → бэкап SQLite + TLS + REALITY ключи = полный
// аварийный переезд. MANIFEST + RESTORE внутри архива (как backup_now в main).
// Retention: интервал часов / хранить дней / минимум копий. Отправка в TG-бот.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"github.com/kambarro/xkit-panel/internal/systemapi"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

//go:embed RESTORE.txt
var restoreDoc string

// Manager — планировщик бэкапов + создание/retention.
type Manager struct {
	mu                          sync.Mutex
	receipts                    receipts
	verify                      func(string) error
	version, domain, configPath string
	store                       *store.Store
	dir                         string // каталог бэкапов
	dbPath                      string
	tgSend                      func(ctx context.Context, file string) error // отправка в бот (опц)
}

func NewManager(st *store.Store, dir, dbPath string) *Manager {
	return &Manager{store: st, dir: dir, dbPath: dbPath}
}

// SetRuntime enables full-server snapshots. Standalone DB-only managers
// remain usable for offline backups without an installed Xray.
func (m *Manager) SetRuntime(version, domain, configPath string) {
	m.version, m.domain, m.configPath = version, domain, configPath
}

// SetTGSend подключает отправку бэкапа в Telegram (бот панели).
func (m *Manager) SetTGSend(fn func(ctx context.Context, file string) error) { m.tgSend = fn }

// Settings — текущие настройки бэкапа из SQLite.
type Settings struct {
	Enabled    bool
	IntervalH  int
	KeepDays   int
	KeepMin    int
	TGSend     bool
	LastBackup int64
}

func (m *Manager) Settings() Settings {
	gi := func(k string, def int) int {
		v, _ := strconv.Atoi(m.store.GetSetting(k, strconv.Itoa(def)))
		return v
	}
	last, _ := strconv.ParseInt(m.store.GetSetting("backup_last", "0"), 10, 64)
	return Settings{
		Enabled:    strings.TrimPrefix(m.store.GetSetting("backup_enabled", "0"), locked) == "1",
		IntervalH:  gi("backup_interval_h", 24),
		KeepDays:   gi("backup_keep_days", 14),
		KeepMin:    gi("backup_keep_min", 3),
		TGSend:     strings.TrimPrefix(m.store.GetSetting("backup_tg_send", "0"), locked) == "1",
		LastBackup: last,
	}
}

// Create — создать бэкап сейчас (кнопка/API/тикер). Возвращает путь к архиву.
// Состав: panel.db (WAL checkpoint!), TLS серты, REALITY/tunnel env, xray config.
func (m *Manager) Create(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, _, send, err := protection(m.store.DB())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return "", fmt.Errorf("backup dir: %w", err)
	}
	// SQLite snapshot через VACUUM INTO (Req4): атомарный консистентный снимок
	// одним SQL-стейтментом (внутри — online backup API), захватывает WAL.
	// НЕ checkpoint+os.ReadFile: между checkpoint и ReadFile писатель мог заком-
	// митить в -wal → «успешный» бэкап без свежих commits (A-25 корень).
	snapPath, err := m.snapshotDB()
	if err != nil {
		return "", fmt.Errorf("snapshot db: %w", err)
	}
	defer os.Remove(snapPath)
	// A-32/A-02: имя с наносекундами + эксклюзивное создание — быстрые повторные
	// бэкапы не перетирают друг друга и concurrent writers не портят архив.
	name := fmt.Sprintf("xkit-panel-backup-%s.tar.gz", time.Now().Format("20060102-150405.000000000"))
	if policy != "" {
		name = strings.TrimSuffix(name, ".tar.gz") + ".locked.tar.gz"
	}
	path := filepath.Join(m.dir, name)
	f, err := os.CreateTemp(m.dir, ".pending-*")
	if err != nil {
		return "", fmt.Errorf("backup file (конфликт имён?): %w", err)
	}
	defer os.Remove(f.Name())
	plain := f.Name()
	if policy != "" {
		// A process exit must not leave an unencrypted backup in the backup directory.
		if err = os.Remove(plain); err != nil {
			f.Close()
			return "", err
		}
		defer f.Close()
		plain = fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	// A-02: архив ОБЯЗАН быть финализирован (tar terminator + gzip CRC/footer +
	// flush) ДО success event/retention/TG-отправки. Раньше Close был только
	// deferred → tgSend получал незавершённый архив (unexpected EOF). Теперь
	// закрываем явно ровно один раз и проверяем каждую ошибку; defer — только
	// защита на ранних ошибочных выходах.
	closeErr := func() error {
		addFile := func(src, name string) error {
			data, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			if m.configPath != "" {
				if filepath.Base(src) == "node_key" {
					if err := store.ValidateSnapshotKey(snapPath, data); err != nil {
						return err
					}
				}
				if src == m.configPath {
					var config struct {
						Inbounds []json.RawMessage `json:"inbounds"`
					}
					if json.Unmarshal(data, &config) != nil || len(config.Inbounds) == 0 {
						return fmt.Errorf("invalid Xray config")
					}
				}
				if len(data) == 0 && (filepath.Base(src) == "tunnel.env" || filepath.Base(src) == "node_key") {
					return fmt.Errorf("empty %s", filepath.Base(src))
				}
			}
			hdr := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), ModTime: time.Now()}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			_, err = tw.Write(data)
			return err
		}
		// база — главное (snapshot via VACUUM INTO, не сырой m.dbPath)
		if err := addFile(snapPath, strings.TrimPrefix(m.dbPath, "/")); err != nil {
			return fmt.Errorf("backup db: %w", err)
		}
		var missing []string
		// конфиг xray (REALITY ключи мастера, outbounds нод)
		configPath := m.configPath
		if configPath == "" {
			configPath = "/usr/local/etc/xray/config.json"
		}
		if err := addFile(configPath, "usr/local/etc/xray/config.json"); err != nil {
			if m.configPath != "" {
				return fmt.Errorf("backup Xray: %w", err)
			}
			missing = append(missing, "xray/config.json")
		}
		// TLS (LE или self-signed)
		filepath.WalkDir("/etc/letsencrypt/live", func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(p, ".pem") {
				// симлинки LE — читаем реальное содержимое
				if real, err := filepath.EvalSymlinks(p); err == nil {
					if aerr := addFile(real, strings.TrimPrefix(p, "/")); aerr != nil {
						missing = append(missing, p)
					}
				}
			}
			return nil
		})
		filepath.WalkDir("/etc/xkit-panel/tls", func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if aerr := addFile(p, strings.TrimPrefix(p, "/")); aerr != nil {
					missing = append(missing, p)
				}
			}
			return nil
		})
		// tunnel.env (uuid каскада)
		if err := addFile(filepath.Join(filepath.Dir(m.dbPath), "tunnel.env"), strings.TrimPrefix(filepath.Join(filepath.Dir(m.dbPath), "tunnel.env"), "/")); err != nil {
			if m.configPath != "" {
				return fmt.Errorf("backup tunnel: %w", err)
			}
			missing = append(missing, "tunnel.env")
		}
		// SSH-ключ мастера к нодам (node_key, node_key.pub, known_hosts)
		for _, kn := range []string{"node_key", "node_key.pub", "known_hosts"} {
			p := filepath.Join(filepath.Dir(m.dbPath), kn)
			if err := addFile(p, strings.TrimPrefix(p, "/")); err != nil {
				if !os.IsNotExist(err) {
					return fmt.Errorf("backup %s: %w", kn, err)
				}
				if kn == "node_key" && m.configPath != "" {
					if e := store.ValidateSnapshotKey(snapPath, nil); e != nil {
						return e
					}
				}
			}
		}
		// camo-custom (загруженный пользователем сайт-прикрытие)
		const site = "/var/www/camo-custom"
		// An absent optional site is fine. A partial site must not displace a complete copy.
		if err := filepath.WalkDir(site, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if p == site && os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			if p == site || !d.Type().IsRegular() {
				return fmt.Errorf("необычный файл в каталоге сайта")
			}
			return addFile(p, strings.TrimPrefix(p, "/"))
		}); err != nil {
			return fmt.Errorf("не удалось сохранить пользовательский сайт: %w", err)
		}
		// MANIFEST + RESTORE
		version := m.store.GetSetting("version", "unknown")
		domain := m.store.GetSetting("domain", "")
		if m.configPath != "" {
			version, domain = m.version, m.domain
		}
		manifest := fmt.Sprintf("XKIT Panel backup\ncreated: %s\nversion: %s\ndomain: %s\ndb: %s\nсостав: panel.db, xray config, tunnel.env, node_key, camo-custom\n", time.Now().UTC().Format(time.RFC3339), version, domain, m.dbPath)
		if m.configPath != "" {
			ips := systemapi.BackupAddresses()
			manifest += fmt.Sprintf("ipv4: %s\nipv6: %s\n", ips.V4.IP, ips.V6.IP)
		}
		for name, content := range map[string]string{"MANIFEST.txt": manifest, "RESTORE.txt": restoreDoc} {
			hdr := &tar.Header{Name: name, Mode: 0644, Size: int64(len(content)), ModTime: time.Now()}
			if werr := tw.WriteHeader(hdr); werr != nil {
				return fmt.Errorf("backup manifest %s: %w", name, werr)
			}
			if _, werr := io.WriteString(tw, content); werr != nil {
				return fmt.Errorf("backup manifest write %s: %w", name, werr)
			}
		}
		// финализация архива: tar terminator → gzip CRC/footer → file flush.
		// Каждая ошибка проверяется — иначе TG/retention получают «успех»
		// на повреждённом архиве (A-02).
		if err := tw.Close(); err != nil {
			return fmt.Errorf("tar close: %w", err)
		}
		if err := gz.Close(); err != nil {
			return fmt.Errorf("gzip close: %w", err)
		}
		if policy == "" {
			if err := f.Close(); err != nil {
				return fmt.Errorf("file close: %w", err)
			}
		}
		// missing-файлы — не фатальны для целостности архива (архив валиден).
		if len(missing) > 0 {
			m.store.AddEvent("backup", "warn", "бэкап без части файлов: "+strings.Join(missing, ", "), "{}")
		}
		return nil
	}
	if err := closeErr(); err != nil {
		// аварийный выход: закрываем что осталось (best-effort) и удаляем
		// повреждённый архив, чтобы retention/TG не раздавали мусор.
		tw.Close()
		gz.Close()
		f.Close()
		return "", err
	}
	if m.verify != nil {
		if info, err := os.Stat(plain); err != nil || info.Size() > maxArchive {
			return "", fmt.Errorf("архив недоступен или больше 128 МБ")
		}
		if err := m.verify(plain); err != nil {
			return "", fmt.Errorf("проверка архива: %w", err)
		}
	}
	if policy != "" {
		sealed, e := os.CreateTemp(m.dir, ".sealed-*")
		if e != nil {
			return "", e
		}
		defer os.Remove(sealed.Name())
		if e = seal(f, sealed, policy); e != nil {
			sealed.Close()
			return "", e
		}
		if e = sealed.Close(); e != nil {
			return "", e
		}
		plain = sealed.Name()
	}
	if err := m.publish(plain, name); err != nil {
		return "", err
	}
	// Only complete, validated archives can replace the last known good copy.
	m.store.SetSetting("backup_last", strconv.FormatInt(time.Now().Unix(), 10))
	m.store.AddEvent("backup", "ok", "бэкап создан: "+name, "{}")
	m.retention()
	// отправка в TG (если включена и бот подключён) — только валидный архив.
	if strings.TrimPrefix(send, locked) == "1" && m.tgSend != nil {
		if _, confirmed := m.store.BackupRecipient(); !confirmed {
			m.store.SetSetting("backup_tg_failed", "1")
			m.store.AddEvent("backup", "warn", "Отправка копий приостановлена: подтвердите нового получателя Telegram", "{}")
		} else if err := m.tgSend(ctx, path); err != nil {
			m.store.SetSetting("backup_tg_failed", "1")
			m.store.AddEvent("backup", "warn", "Бэкап создан, но отправка в Telegram не подтверждена", "{}")
		} else {
			m.store.SetSetting("backup_tg_failed", "0")
			m.store.SetSetting("backup_tg_last", strconv.FormatInt(time.Now().Unix(), 10))
			m.store.AddEvent("backup", "ok", "бэкап отправлен в Telegram", "{}")
		}
	}
	return path, nil
}

// snapshotDB — атомарный консистентный snapshot текущей БД через VACUUM INTO
// (online backup API внутри). Отдельное соединение (не m.store.DB() пул) —
// не конкурирует с писателями панели. busy → retry с backoff.
// Заменяет wal_checkpoint(TRUNCATE)+os.ReadFile: нет гонки checkpoint→ReadFile.
func (m *Manager) snapshotDB() (string, error) {
	snap := filepath.Join(os.TempDir(), fmt.Sprintf("xkit-backup-snap-%d.db", time.Now().UnixNano()))
	if err := store.SnapshotFile(m.dbPath, snap); err != nil {
		return "", err
	}
	return snap, nil
}

// retention — удалить старые бэкапы: старше KeepDays, но оставить минимум KeepMin.
func (m *Manager) retention() {
	s := m.Settings()
	cutoff := time.Now().AddDate(0, 0, -s.KeepDays).Unix()
	good := 0
	for i, item := range m.List() {
		if item["verified"] == true {
			good++
			if good <= max(1, s.KeepMin) {
				continue
			}
		}
		if i < s.KeepMin || item["time"].(int64) >= cutoff {
			continue
		}
		name := item["name"].(string)
		if os.Remove(filepath.Join(m.dir, name)) == nil {
			os.Remove(m.receipt(name))
			m.receipts.Lock()
			delete(m.receipts.cache, name)
			m.receipts.Unlock()
		}
	}
}

// List — список бэкапов (для UI: скачать/удалить).
func (m *Manager) List() []map[string]any {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "xkit-panel-backup-") && strings.HasSuffix(e.Name(), ".tar.gz") {
			info, err := e.Info()
			if err != nil {
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			checked, encrypted := m.inspect(e.Name(), info)
			out = append(out, map[string]any{"verified": checked, "encrypted": encrypted, "name": e.Name(), "size": info.Size(), "time": info.ModTime().Unix()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i]["time"] == out[j]["time"] {
			return out[i]["name"].(string) > out[j]["name"].(string)
		}
		return out[i]["time"].(int64) > out[j]["time"].(int64)
	})
	return out
}

// Start — тикер авто-бэкапа (интервал из настроек, проверяет каждый час).
func (m *Manager) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s := m.Settings()
				if !s.Enabled || s.IntervalH <= 0 {
					continue
				}
				if time.Now().Unix()-s.LastBackup >= int64(s.IntervalH)*3600 {
					if _, err := m.Create(ctx); err != nil {
						logx.Component("backup").Warn("автобэкап не удался", "err", err)
						m.store.AddEvent("backup", "error", "авто-бэкап не удался: "+err.Error(), "{}")
					}
				}
			}
		}
	}()
}

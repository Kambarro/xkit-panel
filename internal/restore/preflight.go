// preflight.go — безопасная распаковка и валидация архива ДО остановки сервисов.
// Одна механика для CLI и API: path allowlist (включая TLS-файлы backup.Create —
// принимаем, но НЕ переносим), нет traversal/symlink (filepath.IsLocal + dedup),
// бюджет compressed/unpacked, обязательная SQLite integrity + schema совместимость
// (подмножество по таблицам/колонкам/типам — не новее), валидный MANIFEST/DB.
package restore

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

const (
	maxUnpackedTotal = 512 << 20 // 512 МБ суммарно распакованных
	maxPerFile       = 128 << 20 // 128 МБ на файл
)

// PreflightExtract распаковывает tar.gz в staging с allowlist + защитой.
// Возвращает ошибку при traversal (filepath.IsLocal), symlink, вне-allowlist,
// дубликате записи или превышении бюджета. Не трогает сервисы — ДО stop.
func PreflightExtract(archive, staging string, lay Layout) error {
	f, err := os.Open(archive)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip: %w (архив повреждён)", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	seen := map[string]struct{}{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar read: %w", err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		// строгая локальность: никаких абсолютных путей, .., встроенных разделителей.
		if !filepath.IsLocal(name) {
			return fmt.Errorf("нелокальный путь в архиве: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return fmt.Errorf("недопустимый тип записи %q (symlink/link/device)", hdr.Name)
		}
		accept, _ := lay.allowed(name)
		if !accept {
			return fmt.Errorf("запись вне allowlist: %q", hdr.Name)
		}
		clean := filepath.Clean(name)
		if _, dup := seen[clean]; dup {
			return fmt.Errorf("дубликат записи в архиве: %q", hdr.Name)
		}
		seen[clean] = struct{}{}
		if hdr.Size > maxPerFile {
			return fmt.Errorf("файл %q превышает лимит %d МБ", hdr.Name, maxPerFile>>20)
		}
		total += hdr.Size
		if total > maxUnpackedTotal {
			return fmt.Errorf("распакованный объём превышает лимит %d МБ", maxUnpackedTotal>>20)
		}
		target := filepath.Join(staging, clean)
		if !isWithinDir(target, staging) {
			return fmt.Errorf("запись выходит за staging: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return fmt.Errorf("mkdir %q: %w", hdr.Name, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return fmt.Errorf("mkdir parent %q: %w", hdr.Name, err)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode&0777))
			if err != nil {
				return fmt.Errorf("create %q: %w", hdr.Name, err)
			}
			n, err := io.Copy(out, tr)
			if err != nil {
				out.Close()
				return fmt.Errorf("write %q: %w", hdr.Name, err)
			}
			if n != hdr.Size {
				out.Close()
				return fmt.Errorf("размер %q несходится: %d ≠ %d", hdr.Name, n, hdr.Size)
			}
			if err := out.Sync(); err != nil {
				out.Close()
				return fmt.Errorf("sync %q: %w", hdr.Name, err)
			}
			out.Close()
		}
	}
	// tar EOF is only its zero-block terminator, not gzip EOF. Read the bounded
	// remainder to force checksum/trailer validation instead of trusting Close.
	remaining := int64(maxUnpackedTotal) - total
	n, err := io.Copy(io.Discard, io.LimitReader(gz, remaining+1))
	if err != nil {
		return fmt.Errorf("gzip trailer: %w", err)
	}
	if n > remaining {
		return fmt.Errorf("trailing unpacked data exceeds archive budget")
	}
	return nil
}

func isWithinDir(target, root string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "."
}

// ValidateStaging проверяет распакованный архив: DB есть, integrity_check ok,
// схема совместима (подмножество текущей — не новее, по таблицам/колонкам/типам),
// MANIFEST валиден.
func ValidateStaging(staging string, lay Layout) error {
	manifestPath := filepath.Join(staging, lay.Manifest)
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("MANIFEST отсутствует/не читается: %w", err)
	}
	if !strings.Contains(string(data), "version:") {
		return fmt.Errorf("MANIFEST без version: — архив не валиден")
	}
	dbPath := filepath.Join(staging, lay.DB)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("panel.db отсутствует в архиве (ожидался %q)", lay.DB)
	}
	if err := validateArchiveDB(dbPath); err != nil {
		return err
	}
	return checkMigration(dbPath)
}

func checkMigration(path string) error {
	// Offline archive tools do not have a target panel build.
	if version := panelupdate.CurrentBuild().Version; version != "" {
		return panelupdate.CheckMigrationPrerequisite(path, version)
	}
	return nil
}

func validateArchiveDB(dbPath string) error {
	dsn := "file:" + dbPath + "?mode=ro&_pragma=busy_timeout(2000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open archive db: %w", err)
	}
	defer db.Close()
	var integrity string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		return fmt.Errorf("integrity_check: %w (мусор/не SQLite)", err)
	}
	if integrity != "ok" {
		return fmt.Errorf("integrity_check: %s", integrity)
	}
	// Panel migrations do not define triggers/views. Accepting executable
	// archive schema would let a settings trigger rewrite the preserved admins
	// after restoreAuth copies them, bypassing the credential invariant.
	var executableSchema int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type IN ('trigger','view')`).Scan(&executableSchema); err != nil {
		return fmt.Errorf("inspect executable schema: %w", err)
	}
	if executableSchema != 0 {
		return fmt.Errorf("архив содержит неподдерживаемые SQLite triggers/views")
	}
	archSchema, err := dbSchemaInfo(db)
	if err != nil {
		return fmt.Errorf("read archive schema: %w", err)
	}
	expected, err := store.MigrationSchema()
	if err != nil {
		return fmt.Errorf("canonical schema: %w", err)
	}
	required := map[string]bool{"settings": true, "admins": true, "clients": true, "nodes": true}
	for t, cols := range archSchema {
		exp, ok := expected[t]
		if !ok {
			return fmt.Errorf("новая схема: таблица %q отсутствует в текущих миграциях — архив новее бинарника", t)
		}
		expByName := map[string]store.ColInfo{}
		for _, c := range exp {
			expByName[c.Name] = c
		}
		for _, c := range cols {
			ec, exists := expByName[c.Name]
			if !exists {
				return fmt.Errorf("новая схема: колонка %q в таблице %q отсутствует в текущих миграциях", c.Name, t)
			}
			if c.PrimaryKey != ec.PrimaryKey || c.NotNull != ec.NotNull {
				return fmt.Errorf("несовместимые ограничения колонки %s.%s (PRIMARY KEY/NOT NULL)", t, c.Name)
			}
			if normType(c.Type) != normType(ec.Type) {
				return fmt.Errorf("новая схема: тип колонки %s.%q = %q, ожидался %q", t, c.Name, c.Type, ec.Type)
			}
		}
	}
	base, err := store.BaseMigrationSchema()
	if err != nil {
		return fmt.Errorf("base schema: %w", err)
	}
	for table, columns := range archSchema {
		present := map[string]bool{}
		for _, column := range columns {
			present[column.Name] = true
		}
		for _, minimum := range base[table] {
			if !present[minimum.Name] {
				return fmt.Errorf("архив не панель-БД: нет базовой колонки %s.%s", table, minimum.Name)
			}
		}
	}
	for t := range required {
		if _, ok := archSchema[t]; !ok {
			return fmt.Errorf("архив не панель-БД: нет таблицы %q", t)
		}
	}
	return nil
}

func normType(t string) string {
	t = strings.TrimSpace(strings.ToLower(t))
	switch t {
	case "int":
		return "integer"
	case "text", "varchar", "":
		return "text"
	}
	return t
}

func dbSchemaInfo(db *sql.DB) (map[string][]store.ColInfo, error) { return store.ReadSchema(db) }

func tableColumnsInfoDB(db *sql.DB, table string) ([]store.ColInfo, error) {
	return store.SchemaColumns(db, table)
}

// ArchiveStats — read-only статистика архивной БД для отчёта analyze.
func ArchiveStats(dbPath string) (clients, nodes int, sshPort string, err error) {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(2000)")
	if err != nil {
		return 0, 0, "", err
	}
	defer db.Close()
	db.QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&clients)
	db.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&nodes)
	var sp string
	db.QueryRow(`SELECT value FROM settings WHERE key='ssh_port'`).Scan(&sp)
	return clients, nodes, sp, nil
}

func quoteIdent(s string) string {
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	for _, b := range []byte(s) {
		if b == '"' {
			out = append(out, '"', '"')
			continue
		}
		out = append(out, b)
	}
	out = append(out, '"')
	return string(out)
}

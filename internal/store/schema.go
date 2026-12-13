// schema.go — каноническая схема панели для preflight restore.
// Открытие :memory: применяет ВСЕ встроенные миграции текущего бинарника →
// достоверный снимок ожидаемой схемы. Restore preflight сравнивает схему архива
// с этой: архив обязан быть ПОДМНОЖЕСТВОМ (старый/совместимый), не надмножеством
// (новая схема — reject). Сравнение не только по именам колонок, но и по типам:
// future-архив с переопределённым типом колонки отклоняется. Не миграция: только
// чтение канона.
package store

import (
	"database/sql"
	"sort"
)

// ColInfo — колонка таблицы (имя + тип) для сравнения схем.
type ColInfo struct {
	Name       string
	Type       string
	PrimaryKey int
	NotNull    bool
}

// MigrationSchema возвращает map[таблица][]ColInfo, которые текущий бинарник
// создаёт своими миграциями. Открывает :memory: (MaxOpenConns=1) и применяет
// все миграции — канон всегда свежий, ручной список не нужен.
func MigrationSchema() (map[string][]ColInfo, error) {
	st, err := Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return ReadSchema(st.DB())
}

// BaseMigrationSchema derives the minimum legacy columns from the original
// embedded migration rather than duplicating a hand-maintained column list.
func BaseMigrationSchema() (map[string][]ColInfo, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	migration, err := migrationsFS.ReadFile("migrations/001_init.sql")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(string(migration)); err != nil {
		return nil, err
	}
	return ReadSchema(db)
}

// ReadSchema reads table/column metadata without mutating the inspected DB.
func ReadSchema(db *sql.DB) (map[string][]ColInfo, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, t)
	}
	rows.Close()
	sort.Strings(tables)
	out := make(map[string][]ColInfo, len(tables))
	for _, t := range tables {
		cols, err := SchemaColumns(db, t)
		if err != nil {
			return nil, err
		}
		out[t] = cols
	}
	return out, nil
}

func SchemaColumns(db *sql.DB, table string) ([]ColInfo, error) {
	rows, err := db.Query("PRAGMA table_info(" + quoteIdent(table) + ")")
	if err != nil {
		return nil, err
	}
	var cols []ColInfo
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return nil, err
		}
		cols = append(cols, ColInfo{Name: name, Type: ctype, PrimaryKey: pk, NotNull: notnull != 0})
	}
	rows.Close()
	return cols, nil
}

// quoteIdent — минимальное экранирование идентификатора для PRAGMA table_info.
// Имена таблиц из миграций — простые \w+, кавычки защищают от SQL-инъекции
// из неизвестного содержимого sqlite_master (предосторожность).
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

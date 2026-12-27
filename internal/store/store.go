// Package store — SQLite-хранилище XKIT Panel (control plane балансировщика).
// modernc.org/sqlite (pure Go, CGO_ENABLED=0). Клиенты/ноды/sticky-карта/события/настройки.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Store struct {
	accessMu     sync.Mutex
	accessBusy   map[string]chan struct{}
	db           *sql.DB
	uptime       nodeUptimeCache
	trafficUsers sync.Map // *trafficUser -> context.CancelFunc; active auxiliary connections only
	countryOps   sync.Map // email -> *CountryChange, only while PushAssignment is pending
	// EventHook — вызывается на каждое событие (P1 #14 webhook). Ставится из main.go.
	EventHook func(kind, severity, message, meta string)
}

// Open открывает/создаёт SQLite БД и применяет миграции.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite: один писатель, избегаем lock
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	// применяем все миграции по порядку (001, 002, ...). Идемпотентно:
	// CREATE TABLE IF NOT EXISTS + ALTER guarded (ошибка duplicate column игнорируется).
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		if _, err := s.db.Exec(string(data)); err != nil {
			// ALTER TABLE ADD COLUMN на уже существующей колонке = duplicate column —
			// идемпотентность: пропускаем (миграция уже применена ранее).
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
	}
	return nil
}

// ExecLogged — публичная обёртка для пакетов, которые пишут через store.DB().
func (s *Store) ExecLogged(query string, args ...any) { s.execLogged(query, args...) }

// execLogged — запись без возврата значения: ошибку не теряем, а логируем с запросом.
func (s *Store) execLogged(query string, args ...any) {
	if _, err := s.db.Exec(query, args...); err != nil {
		logx.Component("store").Error("exec failed", "err", err, "query", query)
	}
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

// ---- Node ----

type Node struct {
	Billing      NodeBilling `json:"-"`
	ID           string
	Name         string
	Country      string
	CountryCode  uint32
	Priority     int
	Price        float64
	Host         string
	Port         int
	SSHPort      int // SSH управления нодой; 0 при записи нормализуется в 22
	Tunnel       string
	TunnelCfg    string
	Health       string
	HealthFails  int
	Expiry       int64 // дата аренды (unix ts), 0 = бессрочно
	Enabled      bool
	Capacity     int     // ёмкость: клиентов = 100% загрузки (0 → дефолт 50)
	MTU          int     // MTU каскадного туннеля (0 → глобальный дефолт)
	LastGoodCfg  string  // последний рабочий конфиг ноды (откат)
	LatencyMs    float64 // текущая задержка пробы (мс)
	UptimePct    float64 // доступность за 24ч (%)
	QualityScore float64 // интегральная оценка качества 0..100
	Note         string  // заметка владельца (хостер/тариф/контакт)
}

func (s *Store) UpsertNode(n Node) error {
	if n.SSHPort == 0 {
		n.SSHPort = 22
	}
	_, err := s.db.Exec(`INSERT INTO nodes(id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,expiry,enabled,capacity,note)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,country=excluded.country,country_code=excluded.country_code,
		priority=excluded.priority,price=excluded.price,host=excluded.host,port=excluded.port,ssh_port=excluded.ssh_port,tunnel=excluded.tunnel,
		tunnel_cfg=excluded.tunnel_cfg,expiry=excluded.expiry,enabled=excluded.enabled,capacity=excluded.capacity,note=excluded.note,updated_at=strftime('%s','now')`,
		n.ID, n.Name, n.Country, n.CountryCode, n.Priority, n.Price, n.Host, n.Port, n.SSHPort, n.Tunnel, n.TunnelCfg, n.Health, n.Expiry, b2i(n.Enabled), n.Capacity, n.Note)
	return err
}

// ExpiredNodes — ноды с истёкшей арендой (для enforce тикера). expiry>0 и <now.
func (s *Store) ExpiredNodes(now int64) ([]Node, error) {
	rows, err := s.db.Query(`SELECT id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,health_fails,expiry,enabled,capacity,latency_ms,uptime_pct,quality_score,note
		FROM nodes WHERE enabled=1 AND expiry>0 AND expiry<?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var en int
		if err := rows.Scan(&n.ID, &n.Name, &n.Country, &n.CountryCode, &n.Priority, &n.Price, &n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails, &n.Expiry, &en, &n.Capacity, &n.LatencyMs, &n.UptimePct, &n.QualityScore, &n.Note); err != nil {
			return nil, err
		}
		n.Enabled = en == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

// NodesByCountry возвращает ноды страны по приоритету (для assignment/failover).
func (s *Store) NodesByCountry(country string) ([]Node, error) {
	rows, err := s.db.Query(`SELECT id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,health_fails,expiry,enabled,capacity,latency_ms,uptime_pct,quality_score,note
		FROM nodes WHERE country=? AND enabled=1 ORDER BY priority ASC, price ASC`, country)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var en int
		if err := rows.Scan(&n.ID, &n.Name, &n.Country, &n.CountryCode, &n.Priority, &n.Price, &n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails, &n.Expiry, &en, &n.Capacity, &n.LatencyMs, &n.UptimePct, &n.QualityScore, &n.Note); err != nil {
			return nil, err
		}
		n.Enabled = en == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) SetNodeHealth(id, health string, fails int) error {
	_, err := s.db.Exec(`UPDATE nodes SET health=?,health_fails=?,updated_at=strftime('%s','now') WHERE id=?`, health, fails, id)
	return err
}

// NodeExists — есть ли нода с таким ID (A-09: проверка коллизии при генерации
// nodeID). До фикса ID = node-<country>-<unix%10000> и UpsertNode перезаписывал
// существующую ноду при коллизии; теперь генератор циклически проверяет наличие.
func (s *Store) NodeExists(id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, id).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ---- Client ----

type Client struct {
	quotaGeneration int64 // pre-RPC token; internal to accounting
	Email           string
	UUID            string
	SubID           string
	Name            string
	Country         string
	CountryCode     uint32
	Expiry          int64
	QuotaBytes      int64
	UsedBytes       int64
	Enabled         bool
	MTU             int // MTU клиентского туннеля (0 → глобальный дефолт)
}

func (s *Store) InsertClientIfAbsent(c Client) (bool, error) {
	return s.InsertClientWithSettings(c, 0, "")
}

// InsertClientWithSettings keeps the same duplicate protection and never
// exposes a new user without their requested device limit or comment.
func (s *Store) InsertClientWithSettings(c Client, hwidLimit int, note string) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO clients(email,uuid,sub_id,name,country,country_code,expiry,quota_bytes,used_bytes,enabled,hwid_limit,note)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(email) DO NOTHING`,
		c.Email, c.UUID, c.SubID, c.Name, c.Country, c.CountryCode, c.Expiry, c.QuotaBytes, c.UsedBytes, b2i(c.Enabled), hwidLimit, note)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteClientIfCredentials — provision rollback удаляет только ту строку,
// которую создал этот запрос; чужое последующее состояние не затрагивается.
func (s *Store) DeleteClientIfCredentials(email, uuid, subID string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM clients WHERE email=? AND uuid=? AND sub_id=?`, email, uuid, subID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) UpsertClient(c Client) error {
	_, err := s.db.Exec(`INSERT INTO clients(email,uuid,sub_id,name,country,country_code,expiry,quota_bytes,used_bytes,enabled)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(email) DO UPDATE SET uuid=excluded.uuid,sub_id=excluded.sub_id,name=excluded.name,
		country=excluded.country,country_code=excluded.country_code,expiry=excluded.expiry,quota_bytes=excluded.quota_bytes,
		enabled=excluded.enabled,updated_at=strftime('%s','now')`,
		c.Email, c.UUID, c.SubID, c.Name, c.Country, c.CountryCode, c.Expiry, c.QuotaBytes, c.UsedBytes, b2i(c.Enabled))
	return err
}

func (s *Store) GetClient(email string) (*Client, error) {
	c, err := scanClient(s.db.QueryRow(`SELECT `+clientCols+` FROM clients WHERE email=?`, email))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ExpiredClients — клиенты с истёкшим сроком (для enforce тикера).
func (s *Store) ExpiredClients(now int64) ([]Client, error) {
	rows, err := s.db.Query(`SELECT `+clientCols+` FROM clients WHERE enabled=1 AND expiry>0 AND expiry<?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- Assignment (sticky-карта) ----

type Assignment struct {
	Email        string
	Country      string
	NodeID       string
	RuleTag      string
	Status       string
	FailoverFrom string
}

func (s *Store) SetAssignment(a Assignment) error {
	_, err := s.db.Exec(`INSERT INTO assignments(email,country,node_id,rule_tag,status,failover_from)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(email,country) DO UPDATE SET node_id=excluded.node_id,rule_tag=excluded.rule_tag,
		status=excluded.status,failover_from=excluded.failover_from,updated_at=strftime('%s','now')`,
		a.Email, a.Country, a.NodeID, a.RuleTag, a.Status, a.FailoverFrom)
	return err
}

func (s *Store) GetAssignment(email, country string) (*Assignment, error) {
	var a Assignment
	err := s.db.QueryRow(`SELECT email,country,node_id,rule_tag,status,failover_from FROM assignments WHERE email=? AND country=?`, email, country).
		Scan(&a.Email, &a.Country, &a.NodeID, &a.RuleTag, &a.Status, &a.FailoverFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// AssignmentsByNode — все клиенты ноды (для failover при отвале).
func (s *Store) AssignmentsByNode(nodeID string) ([]Assignment, error) {
	rows, err := s.db.Query(`SELECT email,country,node_id,rule_tag,status,failover_from FROM assignments WHERE node_id=?`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Assignment
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.Email, &a.Country, &a.NodeID, &a.RuleTag, &a.Status, &a.FailoverFrom); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AllAssignments() ([]Assignment, error) {
	return s.readAssignments(context.Background(), nil)
}

// Keep fallback and empty/any selection identical for live rules and the
// sticky map. Read timestamps in the same statement, never a second snapshot.
func (s *Store) readAssignments(ctx context.Context, updatedAt map[[2]string]int64) ([]Assignment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT email,country,node_id,rule_tag,status,failover_from,updated_at FROM assignments ORDER BY email,updated_at DESC,country`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Assignment
	for rows.Next() {
		var a Assignment
		var ts int64
		if err := rows.Scan(&a.Email, &a.Country, &a.NodeID, &a.RuleTag, &a.Status, &a.FailoverFrom, &ts); err != nil {
			return nil, err
		}
		if updatedAt != nil {
			updatedAt[[2]string{a.Email, a.Country}] = ts
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---- Events ----

func (s *Store) AddEvent(kind, severity, message, meta string) error {
	_, err := s.db.Exec(`INSERT INTO events(kind,severity,message,meta) VALUES(?,?,?,?)`, kind, severity, message, meta)
	// webhook-хук (P1 #14): асинхронная отправка наружу, если настроен.
	// kind=webhook* не эмитим (защита от рекурсии: ошибки доставки тоже события).
	if s.EventHook != nil && !strings.HasPrefix(kind, "webhook") {
		s.EventHook(kind, severity, message, meta)
	}
	return err
}

// PruneEvents — удалить события старше days дней (retention журнала, чтобы БД не росла бесконечно).
func (s *Store) PruneEvents(days int) {
	s.execLogged(`DELETE FROM events WHERE ts < strftime('%s','now') - ?*86400`, days)
}

func (s *Store) RecentEvents(limit int) ([]map[string]any, error) {
	rows, err := s.db.Query(`SELECT id,ts,kind,severity,message,meta FROM events ORDER BY ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, ts int64
		var kind, sev, msg, meta string
		if err := rows.Scan(&id, &ts, &kind, &sev, &msg, &meta); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "ts": ts, "time": time.Unix(ts, 0).UTC().Format(time.RFC3339), "kind": kind, "severity": sev, "message": msg, "meta": meta})
	}
	return out, rows.Err()
}

// ---- Settings ----

const upsertSettingSQL = `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(upsertSettingSQL, key, value)
	return err
}

// MasterExpiry is shared by the dashboard and the bot. Zero means unset.
func (s *Store) MasterExpiry() int64 {
	v, err := strconv.ParseUint(strings.TrimSpace(s.GetSetting("master_expiry", "")), 10, 63)
	if err != nil || v > 253402300799 {
		return 0
	}
	return int64(v)
}

func (s *Store) GetSetting(key, def string) string {
	v, err := s.GetSettingChecked(key, def)
	if err != nil {
		return def
	}
	return v
}

// GetSettingChecked distinguishes a missing preference from an unavailable database.
func (s *Store) GetSettingChecked(key, def string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return def, nil
	}
	return v, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SetUsedBytes устанавливает абсолютное значение used_bytes (кумулятивный счётчик Xray).
func (s *Store) SetUsedBytes(email string, used int64) error {
	_, err := s.db.Exec(`UPDATE clients SET used_bytes=?, updated_at=strftime('%s','now') WHERE email=?`, used, email)
	return err
}

// EnabledClients — все включённые клиенты (для enforce/stats тикера).
func (s *Store) EnabledClients() ([]Client, error) {
	rows, err := s.db.Query(`SELECT email,uuid,sub_id,name,country,country_code,expiry,quota_bytes,used_bytes,enabled,coalesce((SELECT generation FROM quota_period WHERE email=clients.email),0)
		FROM clients WHERE enabled=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		var en int
		if err := rows.Scan(&c.Email, &c.UUID, &c.SubID, &c.Name, &c.Country, &c.CountryCode, &c.Expiry, &c.QuotaBytes, &c.UsedBytes, &en, &c.quotaGeneration); err != nil {
			return nil, err
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

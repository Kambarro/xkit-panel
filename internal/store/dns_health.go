package store

import (
	"context"
	"database/sql"
	"strconv"
)

// HealthUnverified survives a restart without manufacturing a DOWN event or a
// failed sample. Like DOWN it needs fresh proofs before accepting assignments.
const HealthUnverified = "unverified"

func RouteUnavailable(health string) bool {
	return health == "down" || health == HealthUnverified
}

// DNSHealthIncident journals each edge together with its delivery state.
// The event ID keeps a late acknowledgement from silencing a new incident.
func (s *Store) DNSHealthIncident(ctx context.Context, warning string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var ref string
	var sent int64
	err = tx.QueryRowContext(ctx, `SELECT ref,sent_at FROM node_notifications WHERE node_key='master' AND kind='dns_health'`).Scan(&ref, &sent)
	if err != nil && err != sql.ErrNoRows {
		return "", err
	}
	active := err == nil
	if active == (warning != "") {
		if sent != 0 {
			return "", nil
		}
		return ref, nil
	}
	severity, message := "warn", warning
	if warning == "" {
		severity, message = "info", "Проверка DNS-адресов завершена. Текущее состояние туннелей смотрите в разделе «Ноды»."
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO events(kind,severity,message,meta) VALUES('dns_health',?,?,'{}')`, severity, message)
	if err != nil {
		return "", err
	}
	if warning == "" {
		ref = ""
		_, err = tx.ExecContext(ctx, `DELETE FROM node_notifications WHERE node_key='master' AND kind='dns_health'`)
	} else {
		id, e := res.LastInsertId()
		if e != nil {
			return "", e
		}
		ref = strconv.FormatInt(id, 10)
		_, err = tx.ExecContext(ctx, `INSERT INTO node_notifications(node_key,kind,ref,sent_at) VALUES('master','dns_health',?,0)`, ref)
	}
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	if s.EventHook != nil {
		s.EventHook("dns_health", severity, message, "{}")
	}
	return ref, nil
}

func (s *Store) MarkDNSHealthSent(ctx context.Context, ref string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node_notifications SET sent_at=strftime('%s','now') WHERE node_key='master' AND kind='dns_health' AND ref=?`, ref)
	return err
}

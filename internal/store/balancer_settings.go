package store

import (
	"context"
	"fmt"
	"math"
	"strconv"
)

// BalancerSettings — настройки балансировщика (админ, вкладка Балансировщик).
type BalancerSettings struct {
	QualityGap           int     `json:"quality_gap"`
	QualityConfirmations int     `json:"quality_confirmations"`
	QualityWindowHours   int     `json:"quality_window_hours"`
	LoadThreshold        float64 `json:"load_threshold"`    // 0..1, загрузка выше → нода загружена
	FailsToDown          int     `json:"fails_to_down"`     // неудач подряд → down
	ProbeSec             int     `json:"probe_sec"`         // интервал health-проб
	ReevalSec            int     `json:"reeval_sec"`        // интервал переназначения
	EnforceSec           int     `json:"enforce_sec"`       // интервал expiry/quota
	ProbeTimeoutSec      int     `json:"probe_timeout_sec"` // таймаут health-пробы ноды
	IPControl            bool    `json:"ip_control"`
	IPWindowSec          int     `json:"ip_window_sec"`       // окно свежести IP для ip-лимита
	NotifyCooldownMin    int     `json:"notify_cooldown_min"` // антиспам уведомлений (мин)
	NodeAlertPct         int     `json:"node_alert_pct"`      // предупреждение администратору о расходе трафика ноды
	AlertPct             int     `json:"alert_pct"`           // порог % квоты/трафика для уведомления
	DefaultCapacity      int     `json:"default_capacity"`    // ёмкость ноды по умолчанию (клиентов=100%)
	SelectByQuality      bool    `json:"select_by_quality"`   // выбирать ноду по качеству (latency/uptime/load), не только priority
}

// Keep legacy installation defaults separate from the explicit UI recommendation.
func DefaultBalancerSettings() BalancerSettings {
	return BalancerSettings{LoadThreshold: 0.80, FailsToDown: 3, ProbeSec: 15, ReevalSec: 30, EnforceSec: 60, ProbeTimeoutSec: 5, IPWindowSec: 90, NotifyCooldownMin: 5, AlertPct: 90, NodeAlertPct: DefaultNodeWarning, DefaultCapacity: 50, QualityGap: 5, QualityConfirmations: 2, QualityWindowHours: 24}
}
func RecommendedBalancerSettings() BalancerSettings {
	b := DefaultBalancerSettings()
	b.LoadThreshold = 0.90
	b.NodeAlertPct = 90
	b.SelectByQuality = true
	return b
}

type policyInt struct {
	key       string
	ptr       *int
	low, high int
}

func (b *BalancerSettings) integers() []policyInt {
	return []policyInt{
		{"fails_to_down", &b.FailsToDown, 1, 20}, {"probe_sec", &b.ProbeSec, 5, 300}, {"reeval_sec", &b.ReevalSec, 5, 600},
		{"enforce_sec", &b.EnforceSec, 10, 3600}, {"probe_timeout_sec", &b.ProbeTimeoutSec, 1, 30}, {"ip_window_sec", &b.IPWindowSec, 10, 86400},
		{"notify_cooldown_min", &b.NotifyCooldownMin, 1, 1440}, {"node_alert_pct", &b.NodeAlertPct, 1, 100}, {"alert_pct", &b.AlertPct, 1, 100}, {"default_capacity", &b.DefaultCapacity, 1, 100000},
		{"quality_gap", &b.QualityGap, 1, 100}, {"quality_confirmations", &b.QualityConfirmations, 1, 10}, {"quality_window_hours", &b.QualityWindowHours, 1, 24},
	}
}

const minThreshold = 0.01

func BalancerLimits() map[string][2]float64 {
	m := map[string][2]float64{"load_threshold": {minThreshold, 1}}
	var b BalancerSettings
	for _, v := range b.integers() {
		m[v.key] = [2]float64{float64(v.low), float64(v.high)}
	}
	return m
}
func (b BalancerSettings) Validate() error {
	if math.IsNaN(b.LoadThreshold) || b.LoadThreshold < minThreshold || b.LoadThreshold > 1 {
		return fmt.Errorf("load_threshold")
	}
	for _, v := range b.integers() {
		if *v.ptr < v.low || *v.ptr > v.high {
			return fmt.Errorf("%s", v.key)
		}
	}
	return nil
}
func (s *Store) BalancerSettings() BalancerSettings { b, _ := s.BalancerSettingsChecked(); return b }
func (s *Store) BalancerSettingsChecked() (BalancerSettings, error) {
	return s.BalancerSettingsCheckedContext(context.Background())
}
func (s *Store) BalancerSettingsCheckedContext(ctx context.Context) (BalancerSettings, error) {
	b := DefaultBalancerSettings()
	rows, err := s.db.QueryContext(ctx, `SELECT key,value FROM settings WHERE key GLOB 'bal_*' AND key!='bal_ip_control'
		UNION ALL SELECT 'bal_ip_control', `+IPControlSQL)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	values := map[string]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return b, err
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return b, err
	}
	if v, err := strconv.ParseFloat(values["bal_load_threshold"], 64); err == nil && v >= minThreshold && v <= 1 {
		b.LoadThreshold = v
	}
	for _, v := range b.integers() {
		if n, err := strconv.Atoi(values["bal_"+v.key]); err == nil && n >= v.low && n <= v.high {
			*v.ptr = n
		}
	}
	b.SelectByQuality = values["bal_select_by_quality"] == "1"
	b.IPControl = values["bal_ip_control"] == "1"
	return b, nil
}

// All readers must see either the old policy or the complete new one.
func (s *Store) SetBalancerSettings(b BalancerSettings) error {
	if err := b.Validate(); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(upsertSettingSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if _, err = stmt.Exec("bal_load_threshold", strconv.FormatFloat(b.LoadThreshold, 'f', -1, 64)); err != nil {
		return err
	}
	for _, v := range b.integers() {
		if _, err = stmt.Exec("bal_"+v.key, strconv.Itoa(*v.ptr)); err != nil {
			return err
		}
	}
	quality := "0"
	if b.SelectByQuality {
		quality = "1"
	}
	if _, err = stmt.Exec("bal_select_by_quality", quality); err != nil {
		return err
	}
	if _, err = stmt.Exec("bal_ip_control", b2i(b.IPControl)); err != nil {
		return err
	}
	var saved int
	if err = tx.QueryRow(`SELECT value FROM settings WHERE key='bal_node_alert_pct'`).Scan(&saved); err != nil {
		return err
	}
	if saved != b.NodeAlertPct {
		return fmt.Errorf("node_alert_pct not saved")
	}
	if err = tx.QueryRow(`SELECT value FROM settings WHERE key='bal_ip_control'`).Scan(&saved); err != nil {
		return err
	}
	if saved != b2i(b.IPControl) {
		return fmt.Errorf("ip_control not saved")
	}
	return tx.Commit()
}

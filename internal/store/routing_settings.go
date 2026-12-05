package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// RoutingSettingsPatch preserves omitted fields; an explicit empty mode means auto.
type RoutingSettingsPatch struct {
	Mode   *string              `json:"mode"`
	Margin *bool                `json:"margin"`
	Always *routing.AlwaysRules `json:"always"`
	DNS    *routing.DNSConfig   `json:"dns"`
}

// Normalized validates the entire request without changing the store or caller's data.
func (p RoutingSettingsPatch) Normalized() (RoutingSettingsPatch, error) {
	if p.Mode != nil {
		if err := validateRoutingMode(*p.Mode); err != nil {
			return RoutingSettingsPatch{}, err
		}
	}
	if p.Always != nil {
		norm, err := routing.ValidateAlwaysRules(*p.Always)
		if err != nil {
			return RoutingSettingsPatch{}, err
		}
		p.Always = &norm
	}
	if p.DNS != nil {
		norm, err := routing.ValidateDNS(*p.DNS)
		if err != nil {
			return RoutingSettingsPatch{}, err
		}
		p.DNS = &norm
	}
	return p, nil
}

// ApplyRoutingSettings commits all supplied settings together. marginChanged is
// evaluated in the transaction, so refresh decisions never precede a failed commit.
func (s *Store) ApplyRoutingSettings(ctx context.Context, p RoutingSettingsPatch) (marginChanged bool, err error) {
	p, err = p.Normalized()
	if err != nil {
		return false, err
	}
	type setting struct{ key, value string }
	var fields []setting
	if p.Mode != nil {
		fields = append(fields, setting{"routing_mode", *p.Mode})
	}
	if p.Margin != nil {
		v := ""
		if *p.Margin {
			v = "1"
		}
		fields = append(fields, setting{"antifilter_margin", v})
	}
	if p.Always != nil {
		raw, err := json.Marshal(p.Always)
		if err != nil {
			return false, err
		}
		fields = append(fields, setting{"always_rules", string(raw)})
	}
	if p.DNS != nil {
		fields = append(fields, setting{"dns_domestic", p.DNS.Domestic}, setting{"dns_remote", strings.Join(p.DNS.Remote, "\n")})
	}
	if len(fields) == 0 {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if p.Margin != nil {
		var old string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='antifilter_margin'`).Scan(&old); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		marginChanged = (old == "1") != *p.Margin
	}
	for _, f := range fields {
		if _, err := tx.ExecContext(ctx, upsertSettingSQL, f.key, f.value); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return marginChanged, nil
}

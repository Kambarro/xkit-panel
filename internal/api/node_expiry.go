package api

import (
	"fmt"
	"strings"
	"time"
)

// nodeExpiry — YYYY-MM-DD приоритетнее expiry_days; пусто+0 = бессрочно.
func nodeExpiry(date string, days int) (int64, error) {
	date = strings.TrimSpace(date)
	if date != "" {
		parsed, err := time.Parse("2006-01-02", date)
		if err != nil {
			return 0, fmt.Errorf("expiry_date: ожидается YYYY-MM-DD")
		}
		return parsed.Add(24*time.Hour - time.Second).Unix(), nil
	}
	if days > 0 {
		return time.Now().AddDate(0, 0, days).Unix(), nil
	}
	return 0, nil
}

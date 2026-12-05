package api

// json.go — совместимые обёртки над internal/httpx (этап 1.4).
// Реализация маршалинга/записи JSON живёт в httpx, чтобы доменные пакеты
// (logsapi и следующие) не зависели от api. Имена сохранены, чтобы не менять
// сотни вызовов.

import (
	"github.com/kambarro/xkit-panel/internal/httpx"
)

func unmarshalJSONLogged(data []byte, v any) error { return httpx.UnmarshalLogged(data, v) }

func marshalJSONLogged(v any) []byte { return httpx.MarshalLogged(v) }

func marshalJSONIndentLogged(v any) []byte { return httpx.MarshalIndentLogged(v) }
// Package httpx — общие HTTP/JSON-хелперы панели. Вынесены из internal/api
// (этап 1.4), чтобы доменные пакеты (logsapi и далее) не зависели от api:
// одна реализация записи JSON и логированных marshal/unmarshal.

package httpx

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"

	qrcode "github.com/skip2/go-qrcode"
)

// WriteJSON пишет v как JSON с Content-Type: application/json.
// Ошибка кодирования логируется и не рвёт ответ.
func WriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

// UnmarshalLogged — json.Unmarshal с логом ошибки (контракт api.unmarshalJSONLogged).
func UnmarshalLogged(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		log.Printf("JSON unmarshal: %v", err)
		return err
	}
	return nil
}

// MarshalLogged — json.Marshal с логом ошибки.
func MarshalLogged(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		log.Printf("JSON marshal: %v", err)
	}
	return data
}

// MarshalIndentLogged — json.MarshalIndent с логом ошибки.
func MarshalIndentLogged(v any) []byte {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Printf("JSON marshal indent: %v", err)
	}
	return data
}

// QRPNG renders the same subscription locally for web and Telegram.
func QRPNG(data string) ([]byte, error) { return qrcode.Encode(data, qrcode.Medium, 256) }

// QRDataURL keeps the subscription credential out of request URLs and access logs.
func QRDataURL(data string) (string, error) {
	png, err := QRPNG(data)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

// QRCode — PNG QR-код переданной строки (клиентские приложения сканируют ссылку).
// Ошибка кодирования — 500: молча отдавать пустой ответ нельзя.
func QRCode(w http.ResponseWriter, r *http.Request) {
	data := r.URL.Query().Get("data")
	if data == "" {
		http.Error(w, "data required", 400)
		return
	}
	png, err := QRPNG(data)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(png)
}

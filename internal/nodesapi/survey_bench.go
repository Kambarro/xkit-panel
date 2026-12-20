package nodesapi

import "net"

// SurveyPayloadBytes — 16 MiB (owner approved; legacy XKIT мерял 8 MiB).
const SurveyPayloadBytes = 16 * 1024 * 1024

// SurveyResult — результат одного кандидата.
type SurveyResult struct {
	Family       string  `json:"family,omitempty"`
	Transport    string  `json:"transport"`
	Skipped      bool    `json:"skipped,omitempty"`
	OK           bool    `json:"ok"`
	RTTMs        float64 `json:"rtt_ms"`
	DownloadMbps float64 `json:"download_mbps"`
	Error        string  `json:"error,omitempty"`
}

// bestTransport — лучший РАБОЧИЙ транспорт: максимум download_mbps, при равенстве — меньше RTT.
// Нерабочие кандидаты не участвуют. Пустая строка если рабочих нет.
func BestTransport(results []SurveyResult) string {
	return bestMeasurement(results).Transport
}

func bestMeasurement(results []SurveyResult) SurveyResult {
	var best SurveyResult
	for _, r := range results {
		if !r.OK || r.Skipped {
			continue
		}
		if best.Transport == "" || r.DownloadMbps > best.DownloadMbps || (r.DownloadMbps == best.DownloadMbps && r.RTTMs < best.RTTMs) {
			best = r
		}
	}
	return best
}

// freeTCPPort — случайный свободный порт (net.Listen :0 pattern).
func FreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

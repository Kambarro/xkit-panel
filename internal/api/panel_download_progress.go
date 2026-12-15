package api

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/textproto"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Читается вместе с остальным состоянием под panelUpdateMu.
type panelDownloadProgress struct {
	phase       string
	size, total int64
	rate        float64
	lastByte    time.Time
}

func (s *Server) downloadPanelRelease(downloadTag, assetName, tmp string) error {
	download := panelUpdateDownload
	panelStub := download != nil
	if download == nil {
		download = s.curlPanelRelease
	}
	if err := download(downloadTag, assetName, tmp); err != nil {
		return err
	}
	info, err := os.Stat(tmp)
	if err != nil {
		return err
	}
	s.panelUpdateMu.Lock()
	progress := &s.panelUpdate.progress
	if info.Size() > progress.size {
		progress.lastByte = time.Now()
	}
	progress.size, progress.phase, progress.rate = info.Size(), "verifying", 0
	s.panelUpdateMu.Unlock()
	if panelStub {
		return nil
	}
	// SEC-05: подпись и SHA-256 проверяются ДО перехода в ready.
	if err := verifyReleaseFile(downloadTag, assetName, tmp); err != nil {
		return fmt.Errorf("проверка релиза: %w", err)
	}
	return nil
}

func (s *Server) curlPanelRelease(downloadTag, assetName, tmp string) error {
	dlURL := fmt.Sprintf("https://github.com/kambarro/xkit-panel/releases/download/%s/%s", downloadTag, assetName)
	timeout := fmt.Sprintf("%.0f", panelUpdateDownloadTimeout.Seconds())
	// -C - (resume) + --retry: РФ→GitHub медленный (~88 КБ/с, 62 МБ > 5 мин) —
	// докачка с повторами, суммарный прогресс сохраняется между попытками.
	cmd := exec.Command("curl", "-fsSL", "-C", "-", "--retry", "5", "--retry-all-errors", "--retry-delay", "2", "--max-time", timeout, "-D", "-", "-o", tmp, dlURL)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	headers, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		s.panelHeaders(headers)
		// Даже при ошибке разбора не прерываем curl и не выводим заголовки.
		io.Copy(io.Discard, headers)
		done <- cmd.Wait()
	}()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	since := time.Now()
	var base int64
	for {
		select {
		case err := <-done:
			if err != nil {
				return fmt.Errorf("download: %v: %s", err, stderr.String())
			}
			return nil
		case <-ticker.C:
		}
		info, statErr := os.Stat(tmp)
		now := time.Now()
		s.panelUpdateMu.Lock()
		p := &s.panelUpdate.progress
		if statErr == nil {
			n := info.Size()
			if n > p.size {
				p.lastByte = now
				p.phase = "downloading"
			}
			if n < p.size {
				base, since, p.rate = n, now, 0
				p.phase = "connecting"
			}
			p.size = n
			if elapsed := now.Sub(since); elapsed > 0 && n > base {
				p.rate = float64(n-base) / elapsed.Seconds()
			}
			if now.Sub(since) >= time.Second {
				base, since = n, now
			}
			if now.Sub(p.lastByte) >= time.Second {
				p.rate = 0
			}
		}
		s.panelUpdateMu.Unlock()
	}
}

func (s *Server) panelHeaders(r io.Reader) {
	reader := textproto.NewReader(bufio.NewReader(r))
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return
		}
		h, err := reader.ReadMIMEHeader()
		var total int64
		if err == nil {
			total = panelResponseSize(line, h)
		}
		s.panelUpdateMu.Lock()
		s.panelUpdate.progress.total = total
		s.panelUpdateMu.Unlock()
		if err != nil {
			return
		}
	}
}

var panelContentRange = regexp.MustCompile(`(?i)^bytes ([0-9]+)-([0-9]+)/([0-9]+)$`)

func panelResponseSize(line string, h textproto.MIMEHeader) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") || len(h.Values("Content-Length")) > 1 {
		return 0
	}
	var length uint64
	if len(h.Values("Content-Length")) == 1 {
		n, err := strconv.ParseUint(h.Get("Content-Length"), 10, 63)
		if err != nil || len(h.Values("Transfer-Encoding")) != 0 {
			return 0
		}
		length = n
	}
	ranges := h.Values("Content-Range")
	if fields[1] == "200" && len(ranges) == 0 {
		return int64(length)
	}
	// Для 206 Content-Length — лишь размер получаемой части.
	if fields[1] != "206" || len(ranges) != 1 {
		return 0
	}
	m := panelContentRange.FindStringSubmatch(ranges[0])
	if m == nil {
		return 0
	}
	first, e1 := strconv.ParseUint(m[1], 10, 63)
	last, e2 := strconv.ParseUint(m[2], 10, 63)
	total, e3 := strconv.ParseUint(m[3], 10, 63)
	if e1 != nil || e2 != nil || e3 != nil || first > last || last >= total || (h.Get("Content-Length") != "" && length != last-first+1) {
		return 0
	}
	return int64(total)
}

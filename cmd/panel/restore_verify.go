package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"github.com/kambarro/xkit-panel/internal/xray"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Keep subscription identifiers local: never follow redirects, use a proxy or return request URLs in errors.
func verifyLocalPanel(base, path string) error {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(base + "/healthz")
	if err != nil {
		return errors.New("panel not ready")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 16))
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || string(b) != "ok" {
		return errors.New("panel health check failed")
	}
	u := url.URL{Scheme: "file", Path: path}
	db, e := sql.Open("sqlite", u.String()+"?mode=ro&_pragma=busy_timeout(1000)")
	if e != nil {
		return e
	}
	defer db.Close()
	var prefix, id string
	e = db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='sub_prefix'),''),sub_id FROM clients WHERE enabled=1 AND sub_id<>'' ORDER BY email LIMIT 1`).Scan(&prefix, &id)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, s := range []string{prefix, id} {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\") {
			return errors.New("invalid subscription path")
		}
	}
	res, err = client.Get(base + "/" + url.PathEscape(prefix) + "/" + url.PathEscape(id) + "?format=raw")
	if err != nil {
		return errors.New("subscription unavailable")
	}
	defer res.Body.Close()
	b, e = io.ReadAll(io.LimitReader(res.Body, 8<<20))
	data, decErr := base64.StdEncoding.DecodeString(string(b))
	if e != nil || decErr != nil || res.StatusCode != 200 || res.Header.Get("Subscription-Userinfo") == "" || !strings.Contains(string(data), "://") {
		return errors.New("invalid subscription response")
	}
	return nil
}

func (systemdRunner) Verify(path string, panel, core bool) error {
	if core {
		c, err := xray.Dial(env("XKIT_XRAY_API", "127.0.0.1:62789"))
		if err != nil {
			return err
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err = c.ListRules(ctx); err != nil {
			return errors.New("Xray routing API unavailable")
		}
	}
	if panel {
		deadline := time.Now().Add(45 * time.Second)
		for {
			err := verifyLocalPanel("http://127.0.0.1:8080", path)
			if err == nil || time.Now().After(deadline) {
				return err
			}
			time.Sleep(time.Second)
		}
	}
	return nil
}

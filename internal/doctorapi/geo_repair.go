package doctorapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func downloadGeo(ctx context.Context, name string) ([]byte, error) {
	const base = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"
	fail := errors.New("Не удалось подтвердить загрузку базы маршрутизации")
	client := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 4 {
			return fail
		}
		return nil
	}}
	get := func(path string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, fail
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fail
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fail
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || len(b) == 0 || int64(len(b)) > limit {
			return nil, fail
		}
		return b, nil
	}
	sum, err := get(name+".sha256sum", 512)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(sum))
	if len(fields) == 0 {
		return nil, fail
	}
	b, err := get(name, 64<<20)
	if err != nil || !strings.EqualFold(fields[0], fmt.Sprintf("%x", sha256.Sum256(b))) {
		return nil, fail
	}
	return b, nil
}

// Link, not rename: another operation may have restored the file while downloading.
func restoreGeo(ctx context.Context, dir string, fetch func(context.Context, string) ([]byte, error)) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		dst := filepath.Join(dir, name)
		if fi, err := os.Lstat(dst); err == nil {
			if !fi.Mode().IsRegular() || fi.Size() == 0 {
				return errors.New("Проверьте существующую базу маршрутизации")
			}
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		data, err := fetch(ctx, name)
		if err != nil {
			return err
		}
		valid := false
		if name == "geoip.dat" {
			var list geodata.GeoIPList
			if proto.Unmarshal(data, &list) == nil {
				for _, e := range list.Entry {
					if strings.EqualFold(e.Code, "RU") && len(e.Cidr) > 0 {
						valid = true
						break
					}
				}
			}
		} else {
			var list geodata.GeoSiteList
			if proto.Unmarshal(data, &list) == nil {
				for _, e := range list.Entry {
					if strings.EqualFold(e.Code, "CATEGORY-RU") && len(e.Domain) > 0 {
						valid = true
						break
					}
				}
			}
		}
		if !valid {
			return errors.New("Содержимое базы маршрутизации не подтверждено")
		}
		f, err := os.CreateTemp(dir, ".doctor-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		if err == nil {
			err = f.Chmod(0644)
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil || ctx.Err() != nil {
			return errors.New("Запись базы не завершена")
		}
		if err = os.Link(f.Name(), dst); err != nil {
			return err
		}
		if fi, e := os.Stat(dst); e != nil || fi.Size() != int64(len(data)) {
			return errors.New("Размер базы не подтверждён")
		}
	}
	return nil
}

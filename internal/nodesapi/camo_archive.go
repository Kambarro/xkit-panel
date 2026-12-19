package nodesapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/kambarro/xkit-panel/internal/util"
	"golang.org/x/sys/unix"
)

var camoSitegenPath = "/usr/local/lib/xkit-panel/camo_sitegen.py"

var camoCustomSource = func() string {
	if src := camoSourceDir(); src == camoCustomDirSync {
		return src
	}
	return ""
}

func (a *API) camoArchive(ctx context.Context, domain, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !camoDomainOK(domain) || len(domain) > 249 ||
		strings.TrimSpace(name) == "" || !utf8.ValidString(name) ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 || strings.ContainsAny(name, "/\\'\"<>&;|`$") {
		return nil, errors.New("недопустимый домен или имя ноды")
	}
	if custom := camoCustomSource(); custom != "" {
		return packCamo(ctx, custom)
	}
	if fi, err := os.Stat(camoSitegenPath); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("на мастере отсутствует camo_sitegen.py")
	}
	if a.Store == nil {
		return nil, errors.New("недоступны настройки сайта")
	}
	// Конкурирующие установки не должны перезаписывать уже выбранный seed.
	db := a.Store.DB()
	_, err := db.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES('camo_seed',?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE settings.value=''`, util.RandomHex(32))
	if err != nil {
		return nil, fmt.Errorf("сохранение настроек сайта: %w", err)
	}
	var seed string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='camo_seed'`).Scan(&seed); err != nil {
		return nil, fmt.Errorf("чтение настроек сайта: %w", err)
	}
	if seed == "" {
		return nil, errors.New("не задан seed сайта")
	}
	dir, err := os.MkdirTemp("", "xkit-camo-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// CLI принимает только --seed. Собираем argv внутри Python, чтобы seed не попал в ps.
	const run = `import runpy,sys
sys.argv=sys.argv[1:]+['--seed='+sys.stdin.read()]
runpy.run_path(sys.argv[0],run_name='__main__')`
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", run, camoSitegenPath, "--out", dir, "--domain", domain, "--node="+name, "-q")
	cmd.Stdin = strings.NewReader(seed)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("ошибка camo_sitegen.py на мастере: %w", err)
	}
	// sitegen.py записывает seed и его отпечаток в служебный meta.json.
	if err := os.Remove(filepath.Join(dir, "meta.json")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return packCamo(ctx, dir)
}

// Те же ограничения, что у загрузки ZIP и приёмника camo_web.py.
const camoMaxSite = 10 << 20

var camoStaticExt = regexp.MustCompile(`(?i)^\.(html|htm|css|js|mjs|json|webmanifest|xml|txt|jpg|jpeg|png|svg|ico|gif|webp|avif|bmp|woff|woff2|ttf|eot|otf|pdf|mp3|mp4|webm|ogg|wav|vtt)$`)

type camoTarSink struct {
	io.Writer
	left int
}

func (s *camoTarSink) Write(p []byte) (int, error) {
	if len(p) > s.left {
		return 0, errors.New("размер tar превышает 20 МиБ")
	}
	s.left -= len(p)
	return s.Writer.Write(p)
}

func packCamo(ctx context.Context, dir string) ([]byte, error) {
	root, err := os.OpenFile(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(&camoTarSink{gz, 2 * camoMaxSite})
	remaining := 4096
	left := int64(camoMaxSite)
	hasIndex := false
	var walk func(*os.File, string) error
	walk = func(f *os.File, rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() {
			if rel != "" {
				rel += "/"
				if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeDir, Mode: 0755}); err != nil {
					return err
				}
			}
			entries, err := f.ReadDir(remaining + 1)
			if err != nil && err != io.EOF {
				return err
			}
			remaining -= len(entries)
			if remaining < 0 {
				return errors.New("в сайте больше 4096 записей")
			}
			for _, entry := range entries {
				name := entry.Name()
				child := rel + name
				if !fs.ValidPath(child) || strings.Count(child, "/") >= 32 || strings.ContainsAny(name, `\:`) ||
					strings.IndexFunc(name, unicode.IsControl) >= 0 || (strings.HasPrefix(child, ".well-known/") && child != ".well-known/security.txt") ||
					(strings.HasPrefix(name, ".") && child != ".well-known") {
					return errors.New("недопустимый путь сайта")
				}
				if !entry.IsDir() && !entry.Type().IsRegular() {
					return errors.New("ссылки и специальные файлы запрещены")
				}
				// Открываем каждый компонент относительно закреплённого каталога, не следуя ссылкам даже при подмене.
				fd, err := unix.Openat(int(f.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
				if err != nil {
					return err
				}
				file := os.NewFile(uintptr(fd), child)
				err = walk(file, child)
				file.Close()
				if err != nil {
					return err
				}
			}
			return nil
		}
		if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || !camoStaticExt.MatchString(path.Ext(rel)) {
			return errors.New("разрешены только обычные статические файлы сайта")
		}
		if st.Size() > left {
			return errors.New("размер сайта превышает 10 МиБ")
		}
		left -= st.Size()
		if rel == "index.html" {
			hasIndex = st.Size() > 0
		}
		return writeCamoFile(tw, f, rel, st.Size())
	}
	if err := errors.Join(walk(root, ""), tw.Close(), gz.Close(), ctx.Err()); err != nil {
		return nil, err
	}
	if !hasIndex {
		return nil, errors.New("нужен непустой index.html в корне сайта")
	}
	return buf.Bytes(), nil
}
func writeCamoFile(tw *tar.Writer, f *os.File, rel string, size int64) error {
	var magic [4]byte
	n, err := io.ReadFull(f, magic[:min(int(size), len(magic))])
	if err != nil {
		return err
	}
	if string(magic[:2]) == "#!" || string(magic[:2]) == "MZ" || string(magic[:]) == "\x7fELF" {
		return errors.New("исполняемый файл запрещён")
	}
	if err := tw.WriteHeader(&tar.Header{Name: rel, Mode: 0644, Size: size}); err != nil {
		return err
	}
	if _, err := tw.Write(magic[:n]); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, size-int64(n))
	return err
}

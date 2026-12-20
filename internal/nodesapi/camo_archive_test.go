package nodesapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/sys/unix"
)

func archiveFiles(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeDir && h.Mode == 0755 {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Mode != 0644 {
			t.Fatalf("unexpected header: %v", h)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name] = string(b)
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		t.Fatal(err)
	}
	return files
}

func customArchiveSite(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	prev := camoCustomSource
	camoCustomSource = func() string { return root }
	t.Cleanup(func() { camoCustomSource = prev })
	return root
}

func TestCamoArchiveCustom(t *testing.T) {
	root := customArchiveSite(t)
	if err := os.Mkdir(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"index.html": "custom", "assets/main (1).css": "body{}", "meta.json": "{}"}
	for rel, s := range want {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(s), 0700); err != nil {
			t.Fatal(err)
		}
	}
	data, err := New(nil).camoArchive(t.Context(), "node.example.org", "Франция (Paris 1)")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(archiveFiles(t, data), want) {
		t.Fatal("custom site changed or nested below root")
	}
}

func TestCamoArchiveRejectUnsafe(t *testing.T) {
	for _, bad := range []string{"missing", "empty", "root link", "index link", "asset link", "hard link", "fifo.css", `..\escape.css`, "ctrl\nchar.css", "C:escape.css", ".env.txt", "script.js", "depth", "code.PHP", "code.py", "code.CgI", "code.sh", "code.exe", "too large", "cancel"} {
		t.Run(bad, func(t *testing.T) {
			root := customArchiveSite(t)
			index := filepath.Join(root, "index.html")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.WriteFile(index, []byte("x"), 0600))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch bad {
			case "missing":
				must(os.Rename(index, index+".old.html"))
			case "empty":
				must(os.Truncate(index, 0))
			case "root link":
				target := filepath.Join(t.TempDir(), "target")
				must(os.Rename(root, target))
				must(os.Symlink(target, root))
			case "index link":
				must(os.Rename(index, index+".old.html"))
				must(os.Symlink("index.html.old.html", index))
			case "asset link":
				must(os.Symlink("index.html", filepath.Join(root, "asset.css")))
			case "hard link":
				must(os.Link(index, filepath.Join(root, "link.css")))
			case "fifo.css":
				must(unix.Mkfifo(filepath.Join(root, bad), 0600))
			case "depth":
				must(os.MkdirAll(filepath.Join(root, strings.Repeat("d/", 33)), 0700))
			case "script.js":
				must(os.WriteFile(filepath.Join(root, bad), []byte("#!/bin/sh"), 0600))
			case "cancel":
				cancel()
			case "too large":
				asset := filepath.Join(root, "asset.css")
				must(os.WriteFile(asset, nil, 0600))
				must(os.Truncate(asset, (10<<20)-1))
				if _, err := New(nil).camoArchive(ctx, "node.example.org", "Paris"); err != nil {
					t.Fatalf("exactly 10 MiB: %v", err)
				}
				must(os.Truncate(asset, 10<<20))
			default:
				must(os.WriteFile(filepath.Join(root, bad), []byte("body"), 0600))
			}
			if data, err := New(nil).camoArchive(ctx, "node.example.org", "Paris"); err == nil || data != nil {
				t.Fatal("unsafe site accepted")
			}
		})
	}
}

func generatedArchiveAPI(t *testing.T) *API {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	oldSource, oldGen := camoCustomSource, camoSitegenPath
	camoCustomSource = func() string { return "" }
	camoSitegenPath = filepath.Join("..", "..", "tools", "camo_sitegen.py")
	t.Cleanup(func() { camoCustomSource, camoSitegenPath = oldSource, oldGen })
	return New(st)
}

func TestCamoArchiveGenerated(t *testing.T) {
	a := generatedArchiveAPI(t)
	const name = "Франция (Paris 1)"
	const domain = "node.example.org"
	var wg sync.WaitGroup
	var data [3][]byte
	var errs [3]error
	for i := range data {
		wg.Go(func() { data[i], errs[i] = a.camoArchive(t.Context(), domain, name) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	seed := a.Store.GetSetting("camo_seed", "")
	if len(seed) != 64 {
		t.Fatal("missing seed")
	}
	// Приёмник распаковывает stdin без запуска main, SSH и системных служб.
	const unpack = `import sys,runpy,pathlib
runpy.run_path('camo_web.py')['unpack'](sys.stdin.buffer,pathlib.Path(sys.argv[1]))`
	dest := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-B", "-c", unpack, dest)
	cmd.Stdin = bytes.NewReader(data[0])
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("receiver: %v: %s", err, out)
	}
	files := archiveFiles(t, data[0])
	if index, err := os.ReadFile(filepath.Join(dest, "index.html")); err != nil || string(index) != files["index.html"] {
		t.Fatal("wrong index after unpack")
	}

	if !strings.Contains(files["index.html"], domain) || files["assets/style.css"] == "" || files[".well-known/security.txt"] == "" {
		t.Fatal("missing generated site")
	}
	for rel, body := range files {
		if rel == "meta.json" || strings.Contains(body, seed) {
			t.Fatal("seed exposed")
		}
	}
	for _, b := range data[1:] {
		if !reflect.DeepEqual(files, archiveFiles(t, b)) {
			t.Fatal("different results for concurrent initial generation")
		}
	}
	other, err := a.camoArchive(t.Context(), domain, "Франция (Paris 2)")
	if err != nil {
		t.Fatal(err)
	}
	if a.Store.GetSetting("camo_seed", "") != seed || archiveFiles(t, other)["index.html"] == files["index.html"] {
		t.Fatal("expected same seed but node-specific content")
	}
}

func TestCamoArchiveGeneratorErrors(t *testing.T) {
	a := generatedArchiveAPI(t)
	const seed = "test-only-camo-seed"
	if err := a.Store.SetSetting("camo_seed", seed); err != nil {
		t.Fatal(err)
	}
	camoSitegenPath = filepath.Join(t.TempDir(), "generator.py")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	for _, tc := range []struct{ name, body string }{
		{"missing", ""}, {"no index", "pass"}, {"empty", `index.touch()`}, {"exit", `index.write_text('partial');print(sys.argv,file=sys.stderr);sys.exit(1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.body != "" {
				src := `import sys,pathlib
index=pathlib.Path(sys.argv[sys.argv.index('--out')+1])/'index.html'
` + tc.body
				if err := os.WriteFile(camoSitegenPath, []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			data, err := a.camoArchive(t.Context(), "node.example.org", "Paris (1)")
			if err == nil || data != nil || strings.Contains(err.Error(), seed) {
				t.Fatal("generator failure not handled safely")
			}
			if (tc.name == "empty" || tc.name == "no index") && !strings.Contains(err.Error(), "index.html") {
				t.Fatal("generator did not reach index check")
			}
			if tc.name == "missing" && !strings.Contains(err.Error(), "camo_sitegen.py") {
				t.Fatal("missing generator not identified")
			}
			if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
				t.Fatal("generator output not cleaned up")
			}
		})
	}
}

func TestCamoArchiveValidateNode(t *testing.T) {
	root := customArchiveSite(t)
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{{"bad/host", "Paris"}, {"-x.example.org", "Paris"}, {"node.example.org", ""}, {"node.example.org", "a\nb"}, {"node.example.org", "$(id)"}, {"node.example.org", "../foo"}} {
		if _, err := New(nil).camoArchive(t.Context(), tc[0], tc[1]); err == nil {
			t.Errorf("invalid arguments accepted: %q", tc)
		}
	}
}

package main

import (
	"bytes"
	"io/fs"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Release builds must include both translations, every deep link and only referenced images.
func TestEmbeddedGuide(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := webFS.ReadFile("web/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	page := read("index.html")
	if !strings.Contains(page, `id="guide-open"`) {
		t.Fatal("no guide button in panel header")
	}
	links := regexp.MustCompile(`data-guide="([a-z0-9-]+)"|\$\{hint\('([a-z0-9-]+)',`).FindAllStringSubmatch(page, -1)
	if len(links) < 30 || len(links) != strings.Count(page, `class="hint-q"`)-1+strings.Count(page, `${hint(`) {
		t.Fatal("unmapped help controls", len(links))
	}
	files, err := fs.ReadDir(webFS, "web/guide")
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	images := map[string]bool{}
	for _, f := range files {
		stat, err := f.Info()
		if err != nil {
			t.Fatal(err)
		}
		size += stat.Size()
		switch f.Name() {
		case "ru.md", "en.md", "view.js":
			continue
		}
		b, err := webFS.ReadFile("web/guide/" + f.Name())
		if err != nil || !strings.HasSuffix(f.Name(), ".webp") || len(b) < 16 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WEBP" {
			t.Fatal("unexpected guide asset", f.Name())
		}
		images[f.Name()] = false
	}
	if size > 10_000_000 || len(images) == 0 {
		t.Fatal("guide size or missing screenshots", size)
	}
	t.Logf("embedded guide: %d bytes, %d images, %d help links", size, len(images), len(links))
	heading := regexp.MustCompile(`^### (.+) <!-- ([a-z0-9-]+) -->$`)
	image := regexp.MustCompile(`^!\[[^\]]+\]\(([a-z0-9-]+\.webp)\)$`)
	var ids []string
	for _, lang := range []string{"ru", "en"} {
		var ordered []string
		seen := map[string]bool{}
		for _, line := range strings.Split(read("guide/"+lang+".md"), "\n") {
			if strings.HasPrefix(line, "### ") {
				m := heading.FindStringSubmatch(line)
				if m == nil || seen[m[2]] {
					t.Fatal(lang, "invalid or duplicate heading", line)
				}
				seen[m[2]] = true
				ordered = append(ordered, m[2])
			}
			if strings.HasPrefix(line, "![") {
				m := image.FindStringSubmatch(line)
				if m == nil {
					t.Fatal(lang, "invalid illustration", line)
				}
				if _, ok := images[m[1]]; !ok {
					t.Fatal(lang, "missing image", m[1])
				}
				images[m[1]] = true
			}
		}
		for _, l := range links {
			if !seen[l[1]+l[2]] {
				t.Fatal(lang, "missing topic", l[0])
			}
		}
		if ids != nil && !reflect.DeepEqual(ids, ordered) {
			t.Fatal("translation anchors differ")
		}
		ids = ordered
	}
	for f, used := range images {
		if !used {
			t.Error("unused image", f)
		}
	}
	t.Logf("%d topics per language", len(ids))
}

func TestGuideReader(t *testing.T) {
	// Exercise the same parser as the browser without access to the network or user data.
	js, err := webFS.ReadFile("web/guide/view.js")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "--input-type=module")
	cmd.Stdin = bytes.NewReader(append(bytes.Clone(js), []byte(`
 import assert from 'node:assert/strict';
 import {readFileSync} from 'node:fs';
 for (const lang of ['ru','en']) {
   const topics=parseGuide(readFileSync('web/guide/'+lang+'.md','utf8'));
   assert.ok(topics.length>=98 && topics.every(t=>t.title && t.group && t.lines.length>=2));
   assert.ok(topics.find(t=>t.id==='bal-load').lines.join(' ').includes('90%'));
   assert.ok(topics.find(t=>t.id==='rent').lines.join(' ').includes('+30'));
   assert.ok(topics.find(t=>t.id==='setup').image);
 }
 assert.throws(()=>parseGuide('<html>login</html>'));
 assert.throws(()=>parseGuide('## Section\n### Topic <!-- id -->\nText\n![bad](../image.webp)'));
 `)...))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("guide reader: %v %s", err, out)
	}
}

// Isolated form tests must use the same tooltip renderer as the browser.
func uiHintJS(t *testing.T) string {
	t.Helper()
	return uiFunctionBetween(t, "function hint(topic,text)", "const COUNTRIES=")
}

// Catch regressions where a translated article survives but its field loses the link.
func TestGuideExpertCoverage(t *testing.T) {
	// Both languages must resolve every field below via TestEmbeddedGuide.
	page := nodeControlsHTML(t)
	for _, id := range strings.Fields(`api-key appearance backup backup-delivery backup-schedule bans bbr billing-reset billing-stop billing-warning capacity cleanup cooldown cost custom-rules dns-direct duration encrypt enforce expert firewall groups ip-monitor ip-window logs maintenance mtu-client mtu-node node-alert node-budget node-mtu path-mode personal-ip personal-mtu priority protocols provider quota recommend recovery renew restart rollback rollback-time route-lists routing-modes site site-zip storage-policy torrent update user-alert versions`) {
		if !strings.Contains(page, `data-guide="`+id+`"`) && !strings.Contains(page, `${hint('`+id+`',`) {
			t.Errorf("missing contextual link: %s", id)
		}
	}
}

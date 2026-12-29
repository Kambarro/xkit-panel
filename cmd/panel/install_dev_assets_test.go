package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A fresh DEV must still run this release's SSH bootstrap, not the MAIN helper.
func TestInstallDevBootstrap(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(raw), "# Fail2ban: bootstrap\n")
	if !ok {
		t.Fatal("bootstrap missing")
	}
	block, _, ok = strings.Cut(block, "# === запуск")
	if !ok {
		t.Fatal("unexpected block end")
	}
	d := t.TempDir()
	if err = os.WriteFile(d+"/candidate", []byte("#!/bin/sh\necho \"DEV $*\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(d+"/xkit-panel", []byte("#!/bin/sh\necho MAIN\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", "-euc", `INSTALL_DIR=. F2B_FRESH=1 PANEL_VERIFIED=1 SSH_PORT=32123 SSH_FALLBACK_22=1 DEV_PANEL=./candidate
 `+block)
	c.Dir = d
	if out, e := c.CombinedOutput(); e != nil || string(out) != "DEV --bootstrap-fail2ban 32123,22\n" {
		t.Fatalf("wrong bootstrap: %s %v", out, e)
	}
}

func TestInstallDevDownloads(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	_, block, ok := strings.Cut(src, "# === проверка комплектов ===\n")
	if !ok {
		t.Fatal("missing signed DEV preflight")
	}
	block, _, ok = strings.Cut(block, "# === конец проверки комплектов ===")
	if !ok {
		t.Fatal("preflight end")
	}
	for _, mode := range []string{"ok", "different-agent", "bad-signature", "wrong-tag", "missing-agent", "bad-hash", "dirty", "wrong-main"} {
		t.Run(mode, func(t *testing.T) {
			d := t.TempDir()
			script := `set -euo pipefail
TMP=$PWD;REPO=kambarro/xkit-panel;BRANCH=v2.1.4-dev.5;DEV_TAG=$BRANCH;DEV_MAIN=v2.1.3;XRAY_ARCH=64
# Offline transport doubles. Real SHA-256, never writes outside the fixture.
for tag in "$DEV_MAIN" "$DEV_TAG"; do
 mkdir "$tag";version=${tag#v};channel=main;dirty=false
 if [[ $tag == "$DEV_TAG" ]];then
   channel=dev
   if [[ $MODE == wrong-tag ]];then version=2.1.4-dev.1;fi
   if [[ $MODE == dirty ]];then dirty=true;fi
 elif [[ $MODE == wrong-main ]];then channel=dev;fi
 printf '#!/bin/sh\necho '\''{"version":"%s","channel":"%s","commit":"0123456789abcdef0123456789abcdef01234567","dirty":%s,"protocol":1}'\''\n' "$version" "$channel" "$dirty" >"$tag/xkit-panel-linux-64"
 echo agent >"$tag/xkit-agent-linux-64"
 if [[ $MODE == different-agent && $tag == "$DEV_TAG" ]];then echo different >"$tag/xkit-agent-linux-64";fi
 (cd "$tag";sha256sum xkit-* >SHA256SUMS;echo "$tag" >SHA256SUMS.sig)
done
if [[ $MODE == bad-hash ]];then echo corrupt >>"$DEV_TAG/xkit-agent-linux-64";fi
curl(){
 local out='' url=''
 while (($#));do case $1 in -o)out=$2;shift;; https://*)url=$1;; esac;shift;done
 if [[ $url == "https://raw.githubusercontent.com/$REPO/main/assets/allowed_signers" ]];then echo trust >"$out";return;fi
 [[ $url == "https://github.com/$REPO/releases/download/"* ]] || exit 44
 local src=${url#*/releases/download/}
 if [[ $MODE == missing-agent && $src == "$DEV_TAG/xkit-agent-linux-64" ]];then return 22;fi
 cp "$src" "$out"
}
ssh-keygen(){
 [[ $1 == -Y && $2 == verify ]] || exit 45
 local sig=${!#};local tag=$(<"$sig")
 cmp - "$tag/SHA256SUMS" || exit 46
 [[ $MODE != bad-signature || $tag != "$DEV_TAG" ]]
}
` + block + `
test -x "$DEV_PANEL";cmp "$DEV_PANEL" "$DEV_TAG/xkit-panel-linux-64";cmp "$DEV_AGENT" "$DEV_TAG/xkit-agent-linux-64";cmp "$TMP/xkit-panel" "$DEV_MAIN/xkit-panel-linux-64"`
			cmd := exec.Command("bash", "-c", script)
			cmd.Dir = d
			cmd.Env = []string{"PATH=/usr/bin:/bin", "MODE=" + mode}
			out, e := cmd.CombinedOutput()
			if (e == nil) != (mode == "ok") {
				t.Fatalf("%s: %v %s", mode, e, out)
			}
		})
	}
	_, after, ok := strings.Cut(src, `"$DEV_PANEL" --finish-dev-install`)
	if !ok || strings.Contains(after, `xkit-agent`) {
		t.Fatal("agent must already be in place before the panel transition")
	}
}

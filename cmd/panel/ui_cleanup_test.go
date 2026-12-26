package main

import (
	"strings"
	"testing"
)

func TestSharedModalFields(t *testing.T) {
	html := nodeControlsHTML(t)
	if !strings.Contains(html, `id="sq-name" class="panel-field" value="${escHtml(sq.name||'')}"`) {
		t.Fatal("group name must round-trip quoted text")
	}
	if !strings.Contains(html, "#modal .panel-field") || strings.Contains(html, `const sty='style="background:var(--bg);border:`) {
		t.Fatal("modal fields must use shared styles")
	}
	for _, old := range []string{"flex-1 py-2 rounded-lg bg-acc-dim text-white text-sm", `class="px-4 py-2 rounded-lg cell text-sm"`} {
		if strings.Contains(html, old) {
			t.Errorf("duplicate button rules: %s", old)
		}
	}
}

func TestActivityOnlyRefiltersWhenNeeded(t *testing.T) {
	paint := uiFunctionBetween(t, "function paintClientActivity(", "function setClientBar(")
	runUIJavaScript(t, `const assert=require('node:assert/strict');
let calls=0,sort='',filter='';const directory=[{email:'alpha',enabled:true}];
const document={querySelectorAll:()=>[],getElementById:id=>({value:id==='directory-sort'?sort:filter})};
function filterDirectory(){calls++}
`+paint+`
paintClientActivity({alpha:{state:'active'}});assert.equal(calls,1);
paintClientActivity({alpha:{state:'active'}});assert.equal(calls,1);
sort='name';paintClientActivity({});assert.equal(calls,1);assert.equal(directory[0].state,'unknown');
sort='activity';paintClientActivity({alpha:{state:'recent'}});assert.equal(calls,2);
filter='active';sort='';paintClientActivity({alpha:{state:'active'}});assert.equal(calls,3);
filter='expiry';paintClientActivity({alpha:{state:'active'}});assert.equal(calls,4);
`)
}

func TestNodeTunnelChoices(t *testing.T) {
	html := nodeControlsHTML(t)
	for _, key := range []string{"reality", "tcp-reality"} {
		if strings.Count(html, `${nodeTunnelOptions('`+key+`')}`) != 1 {
			t.Errorf("missing transport selector for %s", key)
		}
	}
	runUIJavaScript(t, `const assert=require('node:assert/strict');let locale='ru';`+fnBody(html, "function nodeTunnelOptions(", "function openAddNode(")+`
 for(locale of ['ru','en'])for(const tcp of ['reality','tcp-reality']){
 const options=nodeTunnelOptions(tcp);
 const expected=['xhttp-reality',tcp,'ws-tls','hysteria2'];
 if(tcp==='tcp-reality')expected.push('awg'); // requires an installed agent
 assert.deepEqual([...options.matchAll(/value="([^"]+)"/g)].map(m=>m[1]),expected);
 assert.equal(options.includes(locale==='ru'?'рекомендуется':'recommended'),tcp==='reality');
 }`)
}

func TestProtocolScreenSingleRefresh(t *testing.T) {
	html := nodeControlsHTML(t)
	start := strings.Index(html, "if(id==='protocols')")
	if start < 0 {
		t.Fatal("protocol screen missing")
	}
	line, _, _ := strings.Cut(html[start:], "\n")
	if strings.Count(line, "loadProtocols()") != 1 || strings.Contains(html, "loadAWG()") {
		t.Fatal("protocols must load only once, including AmneziaWG")
	}
	for _, old := range []string{".card-glow", ".node-menu-item", ".dash-kpis", "function protoCostHint(", "function showAWGPeer(", "function dismissSetup("} {
		if strings.Contains(html, old) {
			t.Errorf("unused UI fragment: %s", old)
		}
	}
}

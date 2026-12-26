package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBotTransportUI(t *testing.T) {
	raw, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "async function loadBotStatus()")
	body, _, end := strings.Cut(rest, "function openBotConfig()")
	if !ok || !end {
		t.Fatal("missing bot status")
	}
	js := `const assert=require('node:assert/strict');let locale='ru', data={running:true}, el={}, BASE='';const document={getElementById:()=>el},fetch=async()=>({ok:true,json:async()=>data}),escHtml=s=>String(s).replaceAll('<','&lt;');async function loadBotStatus()` + body + `
 (async()=>{
   const offline = {};
   for(const lang of ['ru','en']){
     locale=lang;
     for(const transport of ['checking','offline','no_nodes','invalid_token','nodes_error']){
       data.transport=transport;
       await loadBotStatus();
       assert.doesNotMatch(el.innerHTML,/работает|running|direct/);
       assert.match(el.innerHTML,/text-warn/);
       if(transport==='offline') offline[lang]=el.innerHTML.replace(/<[^>]*>/g,'').replace(/^●\s*/, '');
     }
     data.transport='tunnel';data.transport_node='<b>node';await loadBotStatus();
     assert.doesNotMatch(el.innerHTML,/<b>/);assert.match(el.innerHTML,/&lt;b>/);
     data.transport='direct';await loadBotStatus();assert.match(el.innerHTML,/direct/);
   }
   assert.deepEqual(offline, {ru:'Связь с Telegram не подтверждена', en:'Connection to Telegram not confirmed'});
 })().catch(e=>{console.error(e);process.exitCode=1})`
	if out, err := exec.Command("node", "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

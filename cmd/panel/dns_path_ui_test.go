package main

import "testing"

func TestUnverifiedDNSLabel(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function nodeDashState(", "function nodeSettingsButton(")+`
 const assert=require('node:assert/strict');let locale='ru';const tr=(a,b)=>locale==='en'?b:a;
 const n={enabled:true,health:'unverified',probe_skip:'dns_endpoint',probe_recovery:2};
 assert.equal(nodeDashState(n),'unverified');assert.match(nodeHealthLabel(n.health),/подтвержден/);assert.match(nodeProbeDetails(n),/DNS/);assert.match(nodeProbeDetails(n),/2\/3/);
 assert.equal(nodeLatency(n),'—');assert.match(nodeBarClass(n),/warn/);
 const exit={...n,probe_skip:'dns_exit'};assert.match(nodeProbeDetails(exit),/не удалось разрешить контрольное имя внутри AWG/);assert.doesNotMatch(nodeProbeDetails(exit),/SSH/);
 locale='en';assert.doesNotMatch(nodeHealthLabel(n.health)+nodeProbeDetails(n),/[а-яё]/i);
 assert.match(nodeProbeDetails(exit),/resolve .*inside AWG/);assert.doesNotMatch(nodeProbeDetails(exit),/SSH|[а-яё]/i);
 assert.match(nodeProbeDetails({...n,probe_skip:'dns_path_unverified'}),/address/);
 assert.doesNotMatch(nodeProbeDetails({...n,enabled:false}),/DNS/);
 `)
}

func TestDNSPathButton(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function checkDNSPath(", "function dnsResultText(")+`
 const assert=require('node:assert/strict'),tr=(ru,en)=>en,box={textContent:''},buttons=[{},{}];
 const group={querySelector:()=>box,querySelectorAll:()=>buttons,isConnected:true},button={closest:()=>group};
 const calls=[];let data={state:'ready',entries:[{ip:'2001:db8::1',verified_at:100,expires_at:130}]};
 const dnsRequest=async(p,b)=>{calls.push([p,b]);return data};
 (async()=>{
 await checkDNSPath(button,'abc','status');assert.match(box.textContent,/2001:db8::1/);assert.match(box.textContent,/expir/i);
 data={state:'unavailable',entries:[],reason:'PRIVATE'};await checkDNSPath(button,'abc','refresh');
 assert.doesNotMatch(box.textContent,/2001:db8|PRIVATE/);assert.equal(calls.length,2);
 assert.deepEqual(calls[1],['nodes/dns-path',{id:'abc',action:'refresh'}]);assert.ok(buttons.every(x=>!x.disabled));
 })().catch(e=>{console.error(e);process.exitCode=1});`)
}

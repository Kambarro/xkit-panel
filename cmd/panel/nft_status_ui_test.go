package main

import "testing"

func TestFail2banListIsText(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "async function loadFail2ban(", "async function setupNodeF2b(")+`
 const assert=require('node:assert/strict'),BASE='',locale='en',tr=(a,b)=>b;
 const controls=[];
 function element(){return {append(...children){controls.push(...children)},querySelector:()=>box};}
 const box=element(),document={getElementById:()=>box,createElement:()=>element()};
 let sheet='';const modal=html=>{sheet=html};
 const id='edge-01',banned=['2001:db8::1%scope','2001:db8::2','192.0.2.6'];
 const fetch=async u=>Response.json(u.endsWith('/nodes')?[{id,name:'Lab'}]:u.includes('?')?{node:id,running:true,banned}:{master:{running:true,banned}});
 (async()=>{
  await loadFail2ban();assert.doesNotMatch(box.innerHTML,/onclick="unbanIP|%scope/);
  await showAllBanned(id);assert.doesNotMatch(sheet,/onclick="unbanIP|%scope/);
  assert.ok(controls.some(c=>c.textContent==='2001:db8::2'));
  assert.ok(controls.some(c=>typeof c.onclick==='function'));
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestFail2banStatusNeedsEnforcement(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "async function loadFail2ban(", "async function showAllBanned(")+`
 const assert=require('node:assert/strict'),BASE='',box={},document={getElementById:()=>box},escHtml=String;
 let locale='ru';const tr=(a,b)=>locale==='en'?b:a;
 const master={running:true,protected:false,repair_block:'f2b_nft_missing'};
 const node={node:'sample',running:true,protected:false,repair_block:'f2b_pending'};
 const fetch=async u=>Response.json(u.endsWith('/nodes')?[{id:'sample',name:'Lab'}]:u.includes('?')?node:{master});
 (async()=>{for(locale of ['ru','en']){
  await loadFail2ban();assert.match(box.innerHTML,/nft/);assert.match(box.innerHTML,/первой блокировки|first ban/i);
  assert.doesNotMatch(box.innerHTML,/var\(--ok\)|setupNodeF2b\(/);
  master.protected=true;delete master.repair_block;await loadFail2ban();assert.match(box.innerHTML,/var\(--ok\)/);
  master.protected=false;master.repair_block='f2b_nft_missing';
 }})().catch(e=>{console.error(e);process.exit(1)});`)
}

package main

import "testing"

func TestDoctorSummaryAndGroups(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function renderDoctorStrip()", "function toggleDoctorDetails()")+`
 const assert=require('node:assert/strict'),tr=(a,b)=>a,locale='ru',pluralRu=(n,a)=>a,doctorRepairs=new Set(),agoStr=()=>'',checkText=String,escHtml=s=>String(s).replaceAll('<','&lt;'),applyExpert=()=>{},els={},document={getElementById:id=>els[id]??={classList:{add(){},remove(){}},querySelector:()=>null}};
 let lastDoctor,window={};const render=checks=>{lastDoctor={ts:123,checks};renderDoctorStrip();renderDoctorDetails();return [els['dash-doc-title'].textContent||els['dash-doc-title'].innerHTML,els['doctor-results'].innerHTML]};
 for(const c of [[],[{id:'test',status:'checking'}],[{id:'bad',status:'unknown'}]]){let [title,html]=render(c);assert.doesNotMatch(title,/всё в порядке|всё работает/i);assert.doesNotMatch(html,/✓/)}
 const ok=Array.from({length:9},(_,i)=>({id:'i'+i,name:'ok'+i,status:'ok'}));
 let [title,html]=render([...ok,{id:'ufw',status:'warn',detail:'same'},{id:'ufw-http',status:'warn',detail:'same'},{id:'ufw-https',status:'warn',detail:'same'},{id:'node_Name_ssh',name:'Name: SSH',node_id:'abc',code:'ssh',status:'error',detail:'<bad>'}]);
 assert.match(title,/проблем/i);assert.equal((html.match(/same/g)||[]).length,1);assert.ok(html.indexOf('Name: SSH')<html.indexOf('ok0'));assert.match(html,/<details/);assert.match(html,/&lt;bad>/);assert.doesNotMatch(html,/<bad>/);
 assert.match(render(ok)[0],/всё работает/i);assert.doesNotMatch(render([{id:'bbr',status:'warn'}])[0],/проблем/i);
 `)
}

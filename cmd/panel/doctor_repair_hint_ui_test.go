package main

import "testing"

func TestDoctorRepairHintUI(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function renderDoctorDetails(){", "function toggleDoctorDetails()")+`
 const assert=require('node:assert/strict');let locale='ru';const tr=(a,b)=>locale==='en'?b:a;
 const box={},document={getElementById:()=>box},checkText=String,escHtml=v=>String(v).replaceAll('<','&lt;').replaceAll('>','&gt;'),doctorRepairs=new Set();
 let expert=false;const applyExpert=()=>{},lastDoctor={checks:[]};
 for (const id of ['node-ufw:fixture','f2b']){
 const c={id,name:'fixture',detail:'detail',status:'warn',repair_hint:{code:'test',ru:'Проверить <script>',en:'Check <script>'}};
 lastDoctor.checks=[c];
 for(locale of ['ru','en']){
 renderDoctorDetails();assert.match(box.innerHTML,locale==='ru'?/Проверить &lt;script&gt;/:/Check &lt;script&gt;/);
 assert.doesNotMatch(box.innerHTML,/<script>|doctorFix\(/);
 }
 c.fixable=c.repairable=true;delete c.repair_hint;renderDoctorDetails();
 assert.match(box.innerHTML,/<button data-expert/);assert.match(box.innerHTML,/data-noexpert/);assert.doesNotMatch(box.innerHTML,/&lt;script/);
 c.status='ok';c.fixable=c.repairable=false;renderDoctorDetails();assert.doesNotMatch(box.innerHTML,/data-noexpert|doctorFix\(/);
 }`)
}

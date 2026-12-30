package main

import "testing"

func TestBackupEncryptedPrompt(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
 (async()=>{
 let attempt=0;
 global.fetch=async (url,opt)=>{assert.equal(url,BASE+'/api/restore/analyze');assert.ok(opt.body.has('archive'));attempt++;if(attempt==1)return {ok:false,status:422,json:async()=>({password_required:true})};assert.equal(opt.body.get('password'),'mock pass');return ok({...report,encrypted:true,ready:true})};
 await openRestoreUpload();await controls['restore-file'].onchange({target:{files:[new File(['test'],'test.tar.gz')]}});assert.ok(controls['restore-password']);controls['restore-password'].value='mock pass';await controls['restore-unlock'].onclick();assert.equal(step,2);assert.equal(attempt,2);assert.ok(!html.includes('mock pass'));assert.equal(saved.size,0);
 showRestoreReport({...report,ready:false,reason:'incomplete'},'incomplete.tar.gz');assert.ok(controls['restore-next'].disabled);
 })().catch(e=>{console.error(e);process.exit(1)})`)
}
func TestBackupHistoryAndExpert(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "async function openBackupConfig()", "async function openRestoreUpload()")+`
 const assert=require('node:assert/strict'),BASE='/test',locale='ru',tr=(ru,en)=>ru,hint=()=>"",agoStr=()=>"today",toast=()=>{};let expertMode=false,html,modal=s=>html=s;
 const document={getElementById:()=>null};const d={enabled:true,backups:[{time:1000,name:'<unsafe>.locked.tar.gz',verified:true,encrypted:true,size:4221}],last_verified:1000,encrypted:true,interval_h:24,keep_days:7,keep_min:2};global.fetch=async()=>({ok:true,json:async()=>d});
 (async()=>{await openBackupConfig();assert.ok(html.includes('Проверить')&&html.includes('Восстановить')&&html.includes('🔒'));assert.ok(!html.includes('<unsafe>'));assert.ok(!html.includes('id="backup-encrypt"'));expertMode=true;await openBackupConfig();assert.ok(html.includes('id="backup-encrypt"')&&html.includes('type="password"'))})().catch(e=>{console.error(e);process.exit(1)})`)
}
func TestZeroRetentionEditable(t *testing.T) {
	runUIJavaScript(t, uiHintJS(t) + uiEscapingFunction(t)+uiFunctionBetween(t, "async function openBackupConfig()", "async function openRestoreUpload()")+`
 const assert=require('node:assert/strict'),BASE='/test',locale='ru',tr=(ru,en)=>ru,expertMode=true,document={getElementById:()=>null};let html;const modal=s=>html=s;
 global.fetch=async()=>({ok:true,json:async()=>({enabled:true,interval_h:24,keep_days:0,keep_min:0})});
 (async()=>{await openBackupConfig();for(const k of ['backup_keep_min','backup_keep_days'])assert.match(html.split('name="'+k+'"')[1].split('>')[0],/min="0"/)})().catch(e=>{console.error(e);process.exit(1)})`)
}
func TestPostRestoreDoctor(t *testing.T) {
	runUIJavaScript(t, restoreJS(t)+`
 let calls=0;
 const runDoctor=async()=>{calls++;return {checks:[{id:'nginx',name:'Nginx',status:'ok'},{node_id:'one',code:'ssh',name:'Berlin: SSH',status:'error'}]}};
 global.fetch=async()=>ok({unit,state:'done'});
 (async()=>{await resumeRestore(unit);assert.equal(calls,1);assert.match(controls['restore-health'].textContent,/Berlin: SSH/);assert.match(controls['restore-health'].textContent,/IP/);await resumeRestore(unit);assert.equal(calls,1)})().catch(e=>{console.error(e);process.exit(1)})`)
}

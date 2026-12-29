package main

import "testing"

func TestDoctorRenewalLanguage(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "const checkLabels={", "async function nodeCheck(id){")+`
 const assert=require('node:assert/strict');let locale='en';
 for(const line of ['Автопродление TLS','Сертификат TLS','Certbot standalone без pre/post hooks: TCP 80 занят (например, nginx); нет deploy hook для перезагрузки nginx; certbot.timer не активен или не включён; проверьте расписание вручную','Настроены webroot XKIT, deploy hook nginx и certbot.timer. Фактическое продление не проверялось']){
   locale='ru';assert.equal(checkText(line),line);locale='en';assert.doesNotMatch(checkText(line),/[а-яё]/iu);
 }
 `)
}

func TestDoctorRenewalUI(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "function renderDoctorDetails(){", "function toggleDoctorDetails()")+`
 const assert=require('node:assert/strict');let locale='ru';const tr=(a,b)=>locale==='en'?b:a;
 const box={},document={getElementById:()=>box},checkText=String,escHtml=v=>String(v).replaceAll('<','&lt;').replaceAll('>','&gt;'),doctorRepairs=new Set();
 const applyExpert=()=>{},lastDoctor={checks:[{id:'cert_renewal',name:'TLS',detail:'standalone <script>',status:'warn',fixable:false}]};
 for (locale of ['ru','en']){
   renderDoctorDetails();assert.match(box.innerHTML,locale==='ru'?/продлени|продлен/iu:/renewal/i);
   assert.doesNotMatch(box.innerHTML,/<script>|doctorFix\(/);
   assert.match(box.innerHTML,/standalone &lt;script&gt;/);
 }
 `)
}

package main

import "testing"

func TestDoctorRenewalLanguage(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "const checkLabels={", "async function nodeCheck(id){")+`
 const assert=require('node:assert/strict');let locale='en';
 for(const line of ['Автопродление TLS','Сертификат TLS','Certbot standalone без pre/post hooks: TCP 80 занят (например, nginx); нет deploy hook для перезагрузки nginx; certbot.timer не активен или не включён; проверьте расписание вручную','Настроены webroot XKIT, deploy hook nginx и certbot.timer. Фактическое продление не проверялось',
   'Шаблон nginx будет обновлён при настройке автопродления TLS',
   'Обнаружена устаревшая схема автопродления TLS. Рекомендуется переход на актуальную схему XKIT. Требуется обновить штатный шаблон nginx для TLS. Certbot использует плагин nginx, а не webroot XKIT',
   'Настройка TLS прервана. Не удалось подтвердить откат. Проверьте защищённый резерв /var/lib/xkit-tls и изменения вручную',
   'Откат TLS не подтверждён. XKIT не остановил certbot.timer. Проверьте расписание и резерв /var/lib/xkit-tls']){
   locale='ru';assert.equal(checkText(line),line);locale='en';assert.doesNotMatch(checkText(line),/[а-яё]/iu);
 }
 `)
}

func TestDoctorRenewalPlan(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 let questions=[];const askPanel=async q=>{questions.push(q);return false},fetchWithTimeout=async()=>posts++;
 (async()=>{
 for(locale of ['ru','en']){
   const ru=locale==='ru',label=ru?'Настроить автопродление':'Set up auto-renewal';
   const steps={tls_template:/HTTP-01/,tls_webroot:ru?/каталог webroot/i:/webroot directory/i,
     tls_method:ru?/Certbot на webroot/i:/Certbot to webroot/i,tls_hook:/hook/i,
     tls_timer:ru?/запустит/i:/start (?:the )?certbot\.timer/i};
   const all=Object.fromEntries(Object.keys(steps).map(k=>[k,true]));
   for(const flags of [all,...Object.keys(steps).map(k=>({[k]:true})),{tls_template:false,tls_timer:false},{}]){
     const c={...offer('cert_renewal'),...flags,key:'PRIVATE-KEY',stamp:'PRIVATE-STAMP',fix_label:'PRIVATE-LABEL'};
     const html=render(c);assert.equal(html.split(label).length,2);assert.doesNotMatch(html,/SSH|doctorNext\(|doctorLogs\(|PRIVATE-STAMP|PRIVATE-LABEL/);
     questions=[];await click(c);assert.equal(posts,0);assert.equal(questions.length,1);
     const q=questions[0];assert.ok(q.includes(c.domain));assert.doesNotMatch(q,/SSH|PRIVATE|tls_/);
     if(!ru)assert.doesNotMatch(q,/[а-яё]/iu);
     for(const [k,re] of Object.entries(steps))assert.equal(re.test(q),flags[k]===true,k+': '+q);
     for(const re of [/ACME/,/127\.0\.0\.1:8081/,ru?/разделит ошибки API/i:/separate API errors/i])assert.equal(re.test(q),flags.tls_template===true,q);
     if(flags.tls_template)assert.match(q,ru?/при необходимости/i:/as needed/i);
    assert.equal((ru?/не остановит таймер/i:/will not stop the timer/i).test(q),flags.tls_timer===true,q);
     assert.match(q,ru?/неоднозначн.*остановит/is:/ambiguous.*stop/is);
     if(flags.tls_template||flags.tls_hook)assert.match(q,ru?/nginx.*reload.*без перезапуска/is:/reload.*nginx.*without restarting/is);
     assert.match(q,ru?/резерв.*таймер.*Let's Encrypt.*staging.*сертификат.*ключ.*только свои.*не перезапишет/is:/backup.*timer.*Let's Encrypt.*staging.*certificate.*key.*only its own.*not overwrite/is);
   }
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorRenewalConsent(t *testing.T) {
	runUIJavaScript(t, doctorMasterJS(t)+`
 let now=1000000,change,questions=0,notice='';Date.now=()=>now;
 const askPanel=async()=>{questions++;change();return true},toast=text=>notice=text;
 const fetchWithTimeout=async()=>posts++,runDoctor=async()=>{};
 (async()=>{
 for(locale of ['ru','en']){
   const c={...offer('cert_renewal'),key:'PRIVATE',tls_method:true};render(c);
   change=()=>{};questions=0;
   await click({...c,key:'old'});await doctorFix(c.id,{});assert.equal(questions,0);
   doctorRepairs.add(c.id);await click(c);doctorRepairs.clear();assert.equal(questions,0);
   for(change of [()=>{now+=300000},()=>{expertMode=false},()=>{lastDoctor.checks=[]},
     ...['tls_template','tls_timer','tls_method','tls_hook','tls_webroot'].map(k=>()=>{lastDoctor.checks[0][k]=!c[k]})]){
     expertMode=true;notice='';questions=0;lastDoctor={ts:now/1000,checks:[{...c}]};await click(c);
     assert.equal(questions,1);assert.equal(posts,0);assert.match(notice,locale==='ru'?/устарел/:/changed/);assert.doesNotMatch(notice,/PRIVATE/);
   }
 }
 })().catch(e=>{console.error(e);process.exit(1)})`)
}

func TestDoctorRenewalAdvice(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+uiFunctionBetween(t, "const checkLabels={", "async function nodeCheck(id){")+
		uiFunctionBetween(t, "function renderDoctorDetails(){", "function toggleDoctorDetails()")+`
 const assert=require('node:assert/strict'),box={},document={getElementById:()=>box},doctorRepairs=new Set();
 let locale='ru',lastDoctor;const tr=(a,b)=>locale==='en'?b:a,applyExpert=()=>{};
 for(locale of ['ru','en']){
   const row={id:'cert_renewal',status:'warn',detail:'Небезопасный путь, владелец или права файлов продления',key:'PRIVATE',stamp:'PRIVATE'};
   lastDoctor={checks:[row]};renderDoctorDetails();
   assert.match(box.innerHTML,locale==='ru'?/Небезопасный путь.*недоступн.*Проверьте.*Certbot/s:/Unsafe renewal path.*unavailable.*Check.*Certbot/s);
   assert.doesNotMatch(box.innerHTML,/doctorFix\(|PRIVATE/);
   row.repair_hint={ru:'Сверьте владельца <файла>',en:'Check the <file> owner'};renderDoctorDetails();
   assert.match(box.innerHTML,locale==='ru'?/Сверьте владельца &lt;файла&gt;/:/Check the &lt;file&gt; owner/);
   assert.doesNotMatch(box.innerHTML,/doctorFix\(|PRIVATE|DNS/);
   Object.assign(row,{domain:'panel.example.org',fixable:true,tls_timer:true,detail:'certbot.timer не активен или не включён; проверьте расписание вручную'});
   renderDoctorDetails();assert.match(box.innerHTML,/certbot\.timer/);assert.match(box.innerHTML,/doctorFix\(/);
   assert.doesNotMatch(box.innerHTML,/вручную|manually|Сверьте владельца|Check the &lt;file&gt; owner|SSH/);
   if(locale==='en')assert.doesNotMatch(box.innerHTML.replace(/<[^>]+>/g,''),/[а-яё]/iu);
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

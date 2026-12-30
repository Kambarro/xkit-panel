package main

import "testing"

func TestWebhookEditor(t *testing.T) {
	runUIJavaScript(t, uiEscapingFunction(t)+"\n"+uiHintJS(t)+"\n"+uiFunctionBetween(t, "// ===== WEBHOOK", "// ===== API-КЛЮЧИ")+`
const assert=require('node:assert/strict'),BASE='/panel',tr=(ru,en)=>locale==='en'?en:ru;
let locale='ru', html='', form, controls, calls=[], closed=false, notice='', selected=[];
const document={getElementById:id=>id==='webhook-form'?form:null};
const toast=text=>notice=text,closeModal=()=>closed=true;
const hostile='"><img src=x onerror=alert(1)>';
let data={enabled:true,secret_set:true,url:hostile,secret:hostile,events:'client,nodes,'+hostile};
const ok=body=>({ok:true,status:200,json:async()=>body});
let response=()=>ok(data);
async function fetch(url,options={}){calls.push({url,...options});return response()}
function modal(markup){
 html=markup;controls={};selected=[];
 for(const field of markup.matchAll(/<(?:input|button|fieldset|output) [^>]*name="([^"]+)"[^>]*>/g)){
 const item={checked:/\bchecked\b/.test(field[0]),value:field[0].match(/value="([^"]+)"/)?.[1]||'',disabled:false};
 if(field[1]==='event')selected.push(item);else controls[field[1]]=item;
 }
 form={elements:controls,isConnected:true,querySelectorAll:()=>selected};
}
let ticket=0;modal.beginRead=()=>{const n=++ticket;return ()=>n!==ticket};
(async()=>{
 for(locale of ['ru','en']){
 await openWebhookConfig();
 assert.ok(!html.includes(hostile),'stored fields reached HTML');
 for(const name of ['url','sign','events'])assert.ok(html.includes('data-guide="webhook-'+name+'"'));
 assert.ok(html.includes(locale==='ru'?'Проверить':'Test'));
 assert.equal((html.match(/type="password"/g)||[]).length,2);
 const codes=selected.map(c=>c.value);
 for(const code of ['client_created','node_down','ip_limit','node_up','client_deleted','backup'])assert.ok(codes.includes(code),code);
 assert.equal(new Set(codes).size,codes.length);
 for(const code of ['client','nodes','webhook_test','webhook_config'])assert.ok(!codes.includes(code));
 assert.equal(controls.all.checked,false);assert.equal(controls.legacy.checked,true);
 calls=[];controls.secret.value='draft';await controls.check.onclick();assert.equal(calls.length,0);
 const save=()=>form.onsubmit({preventDefault(){}});
 response=()=>({ok:false,status:500,text:async()=>hostile});await save();
 assert.deepEqual(JSON.parse(calls.at(-1).body),{secret:'draft'});
 assert.ok(!closed&&controls.secret.value==='draft'&&controls.result.textContent&&!controls.result.textContent.includes(hostile));
 response=()=>{throw Error(hostile)};await save();assert.equal(controls.secret.value,'draft');assert.equal(controls.fields.disabled,false);
 controls.secret.value='';controls.legacy.checked=false;calls=[];await save();assert.equal(calls.length,0,'empty selection broadened');
 selected.find(c=>c.value==='client_created').checked=true;await save();assert.deepEqual(JSON.parse(calls.at(-1).body),{events:'client_created'});
 selected.forEach(c=>c.checked=false);controls.legacy.checked=true;calls=[];
 response=()=>ok({ok:true,sent:false});await controls.check.onclick();const failed=controls.result.textContent;
 assert.equal(calls.length,1);assert.equal(calls[0].url,BASE+'/api/webhook/test');assert.equal(calls[0].method,'POST');assert.equal(calls[0].body,undefined);
 response=()=>ok({ok:true,sent:true});await controls.check.onclick();assert.notEqual(controls.result.textContent,failed);assert.match(controls.result.textContent,/2xx/);
 response=()=>ok(data);
 }
 const legacy=' \ufeffnode_down ,node_up\ufeff, old_code ';
 renderWebhook({...data,events:legacy});
 selected.find(c=>c.value==='backup').checked=true;
 calls=[];response=()=>ok({ok:true});await form.onsubmit({preventDefault(){}});
 assert.deepEqual(JSON.parse(calls[0].body),{events:'backup,'+legacy});
 assert.deepEqual(selected.filter(c=>c.checked).map(c=>c.value),['backup']);
 assert.equal(controls.legacy.checked,true);
 renderWebhook({...data,events:'\ufeff*,\u0085client_created\u0085'});
 assert.equal(controls.all.checked,false,'BOM turned a legacy code into a wildcard');
 assert.deepEqual(selected.filter(c=>c.checked).map(c=>c.value),['client_created']);
 renderWebhook({...data,events:'\u0085*\u0085'});assert.equal(controls.all.checked,true);
 const original=form;response=()=>({ok:false,status:503});await openWebhookConfig();assert.equal(form,original);assert.ok(notice);
 response=()=>ok(data);const pending=openWebhookConfig();ticket++;await pending;
 assert.ok(form===original,'stale read replaced the active editor');
})().catch(err=>{console.error(err);process.exitCode=1});`)
}

package main

import "testing"

// Resolve the real handlers' promises in a controlled order. No clocks, SSH or live API.
func TestNavigationAsyncCreate(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "modal.beginRead=", "function modal(html){")+uiFunctionBetween(t, "async function openCreateClient()", "async function createClient(e)")+`
 const assert=require('node:assert/strict');
 const screenVisit=1,locale='ru',expertMode=true;
 let finish,reads=0,opened=0;
 function modal(html){opened++;assert.match(html,/form data-full="true"/);}
 function clientFormHTML(){reads++;return new Promise(r=>finish=r);}
 (async()=>{
   const first=openCreateClient();await openCreateClient();finish('<input>');await first;
   assert.equal(reads,1);assert.equal(opened,1,'double click must still open one form');
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestNavigationAsyncCancel(t *testing.T) {
	runUIJavaScript(t, extractExpertCoreJS(t)+`
 const assert=require('node:assert/strict'),BASE='',locale='ru';
 const document={querySelectorAll:()=>[],getElementById:()=>null};
 let finish,cancel,posts=0;
 function fetch(url,opts){if(opts?.method==='POST')posts++;return new Promise(r=>finish=r);}
 function askPanel(){return new Promise(r=>cancel=r);}
 (async()=>{
   for(const early of [false,true]){
     expertMode=false;
     const read=initExpertMode(),prompt=toggleExpert(true);
     const reply=async()=>{finish({ok:true,json:async()=>({value:'1'})});await read;};
     if(early)await reply();cancel(false);await prompt;if(!early)await reply();
     assert.equal(posts,0);assert.equal(expertMode,true,'cancel must preserve loaded preference');
   }
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

func TestNavigationAsyncPassport(t *testing.T) {
	runUIJavaScript(t, uiFunctionBetween(t, "modal.beginRead=", "function modal(html){")+uiFunctionBetween(t, "let passportPollTimer=", "async function toggleNode(")+`
 const assert=require('node:assert/strict'),BASE='',locale='ru',tr=x=>x,escHtml=String;
 let screenVisit=1,html='',report,finish,timer,reads=0;
 const document={getElementById:id=>id==='passport-output'?report:{}};
 function modal(s){modal.pending=null;html=s;report=s.includes('passport-output')?{}:null;}
 function fetch(){reads++;return new Promise(r=>finish=r);}
 const reply=()=>finish({ok:true,json:async()=>({status:'running',output:'A'})});
 const setTimeout=fn=>{timer=fn;return 1},clearTimeout=()=>{},askPanel=async()=>true;
 (async()=>{
   openNodePassport('a','Alpha');
   const first=showPassport('a','bench','Alpha');modal('node B');reply();await first;
   assert.equal(html,'node B','late passport must not replace another node');
   openNodePassport('a','Alpha');const current=showPassport('a','bench','Alpha');reply();await current;
   assert.equal(report.textContent,'A');
   const previous=timer;
   const post=runPassport('a','bench','Alpha');await Promise.resolve();
   const before=reads;modal('passport-output B');reply();await post;previous();
   assert.equal(reads,before,'old job or poll fetched another report after navigation');
 })().catch(e=>{console.error(e);process.exit(1)});`)
}

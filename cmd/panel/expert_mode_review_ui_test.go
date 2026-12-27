package main

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func runExpertReviewJS(t *testing.T, extra, assertions string) {
	t.Helper()
	html := expertHTML(t)
	modalJS := fnBody(html, "function modal(html){", "function closeModal(){")
	pre := `const assert=require('node:assert/strict');
 const BASE='';let locale='ru';let answer={value:'0'};let fetchImpl=async(url,opts)=>({ok:true,status:200,json:async()=>opts?.method==='POST'?{ok:"true"}:answer});
 const fetch=(...args)=>fetchImpl(...args);const askPanel=()=>true;const toast=()=>{};const loadAPIKeys=()=>{};
 const tech={style:{display:'none'},value:'1340'};
 const ids={'expert-toggle':{checked:false},'expert-toggle-mob':{checked:false},'modal':{innerHTML:'',style:{},showModal(){this.open=true},firstElementChild:{focus(){}}}};
 const document={getElementById:id=>ids[id]||null,querySelectorAll:s=>s==='[data-expert]'?[tech]:[],body:{appendChild(){}},createElement:()=>({style:{}})};
 `
	script := pre + extractExpertCoreJS(t) + "\n" + modalJS + "\n" + extra + "\n(async()=>{" + assertions + "\n})().catch(e=>{console.error(e);process.exit(1)});"
	cmd := exec.Command("node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("expert review failed: %v\n%s", err, out)
	}
}

func TestExpertModalImmediatelyAppliesVisibility(t *testing.T) {
	runExpertReviewJS(t, "", `expertMode=true;modal('<input data-expert>');assert.equal(tech.style.display,'','new modal must reveal technical controls in expert mode');assert.equal(tech.value,'1340');`)
}
func TestExpertToggleSynchronizesBothControls(t *testing.T) {
	runExpertReviewJS(t, "", `expertMode=false;applyExpert();await toggleExpert(true);assert.equal(ids['expert-toggle'].checked,true,'desktop must reflect selected mode');assert.equal(ids['expert-toggle-mob'].checked,true,'mobile must reflect selected mode');await toggleExpert(false);assert.equal(ids['expert-toggle'].checked,false);assert.equal(ids['expert-toggle-mob'].checked,false);`)
}
func TestExpertConfirmsMutationAndDoesNotReplayIt(t *testing.T) {
	runExpertReviewJS(t, "", `
 ids['expert-toggle-settings']={checked:false};
 let saved='',posts=0;
 fetchImpl=async(url,opts)=>{
   if(opts?.method!=='POST')return {ok:true,json:async()=>({value:saved})};
   posts++;
   if(posts===1)return {ok:false,status:500};
   if(posts===2){saved='1';throw Error('response lost')}
   return {ok:true,json:async()=>({ok:false})};
 };
 await toggleExpert(true);assert.equal(expertMode,false);
 await toggleExpert(true);assert.equal(expertMode,true);
 await toggleExpert(false);assert.equal(expertMode,true);
 assert.equal(posts,3);
 for(const id of ['expert-toggle-settings','expert-toggle','expert-toggle-mob']){
   assert.equal(ids[id].checked,true);assert.equal(ids[id].disabled,false);
 }`)
}

func TestExpertDelayedLoadCannotUndoUserSelection(t *testing.T) {
	runExpertReviewJS(t, "", `let finish;fetchImpl=async(url)=>url.includes('?key=')?new Promise(r=>{finish=r}):({ok:true,status:200,json:async()=>({ok:true})});const pending=initExpertMode();await toggleExpert(true);finish({ok:true,json:async()=>({value:'0'})});await pending;assert.equal(expertMode,true,'stale read must not undo newer selection');`)
}
func TestVersionActionsOnlyInSettings(t *testing.T) {
	html := expertHTML(t)
	start := strings.Index(html, `<section id="settings"`)
	end := strings.Index(html[start:], `<section id="logs"`)
	if start < 0 || end < 0 {
		t.Fatal("settings section missing")
	}
	if strings.Contains(html[:start], `onclick="openXrayVersions()"`) {
		t.Error("Xray version action still exists in footer/header")
	}
	if !strings.Contains(html[start:start+end], `onclick="openXrayVersions()"`) {
		t.Error("Xray version action must be preserved in expert settings")
	}
}
func TestExpertControlsKeepSingleStyleAttribute(t *testing.T) {
	html := expertHTML(t)
	tag := regexp.MustCompile(`<[^<>\n]*data-expert[^<>\n]*>`)
	style := regexp.MustCompile(`\bstyle="`)
	for _, s := range tag.FindAllString(html, -1) {
		if len(style.FindAllString(s, -1)) > 1 {
			t.Errorf("duplicate style discards control appearance: %s", s)
		}
	}
}
func TestBasicUpdateMetadataIsTextAndTagRemainsPinned(t *testing.T) {
	html := expertHTML(t)
	updateJS := fnBody(html, "async function loadPanelUpdateStatus(){", "async function applyPanelUpdate(){")
	escapeJS := fnBody(html, "function escHtml(s){", "\n")
	extra := escapeJS + "\n" + updateJS + `
const downloads=[];async function startPanelDownload(...args){downloads.push(args)};function panelUpdateShowError(e){throw Error(e)};`
	runExpertReviewJS(t, extra, `const payload='<img src=x onerror=alert(1)>';answer={current:payload,latest:'1.9.4'+payload,update_available:true};ids['panel-update-status']={innerHTML:'',textContent:''};ids['panel-update-stable-btn']={style:{},textContent:''};await loadPanelUpdateStatus();assert.ok(!ids['panel-update-status'].innerHTML.includes('<img'),'status must not interpret API metadata as HTML');await quickPanelUpdate();assert.ok(!ids.modal.innerHTML.includes('<img'),'confirmation must escape API metadata');assert.equal(downloads.length,1);assert.equal(downloads[0][0],'main');assert.equal(downloads[0][1],answer.latest,'selected stable tag must not be changed');`)
}
func TestBasicUpdateHTTPFailureIsNotReportedAsCurrent(t *testing.T) {
	html := expertHTML(t)
	updateJS := fnBody(html, "async function loadPanelUpdateStatus(){", "async function applyPanelUpdate(){")
	escapeJS := fnBody(html, "function escHtml(s){", "\n")
	extra := escapeJS + "\n" + updateJS + `
const failures=[];const downloads=[];async function startPanelDownload(...a){downloads.push(a)};function panelUpdateShowError(e){failures.push(String(e))};`
	runExpertReviewJS(t, extra, `fetchImpl=async()=>({ok:false,status:401,json:async()=>({error:'unauthorized'})});await quickPanelUpdate();assert.equal(failures.length,1,'HTTP error must surface, not claim latest stable is installed');assert.ok(failures[0].includes('401'));assert.equal(downloads.length,0);`)
}
func TestExpertUpdateLabelsHaveEnglishTranslations(t *testing.T) {
	html := expertHTML(t)
	var dict string
	for _, line := range strings.Split(html, "\n") {
		if strings.HasPrefix(line, "const I18N=") {
			dict = line
			break
		}
	}
	if dict == "" {
		t.Fatal("translation dictionary missing")
	}
	runExpertReviewJS(t, dict, `for(const key of ['panel_update','expert_versions','xray_versions','check'])assert.equal(typeof I18N.en[key],'string','new update label lacks English translation: '+key);`)
}
func TestBasicUpdateErrorIsVisibleAndRetryStaysBasic(t *testing.T) {
	html := expertHTML(t)
	helper := fnBody(html, "function panelUpdateShowError(error,en){", "async function installPanelUpdate(")
	extra := helper + `
const opened=[];const buttons=[];async function quickPanelUpdate(){opened.push('basic')};async function applyPanelUpdate(){opened.push('expert')};`
	runExpertReviewJS(t, extra, `ids['panel-update-msg']={style:{},textContent:'',after:b=>buttons.push(b)};expertMode=false;panelUpdateShowError('HTTP 401',false);assert.ok(ids['panel-update-msg'].textContent.includes('HTTP 401'),'pre-download error must be shown in Settings');assert.equal(buttons.length,1);await buttons[0].onclick();assert.deepEqual(opened,['basic'],'ordinary retry must not expose advanced channels');expertMode=true;panelUpdateShowError('HTTP 500',false);await buttons[1].onclick();assert.deepEqual(opened,['basic','expert']);`)
}

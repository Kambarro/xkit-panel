package main

// TDD-тесты упрощения панели: технические возможности сохраняются, но уходят в
// экспертный режим; управляющие update-шорткаты убраны из угла/мобильной шапки;
// рабочий вход обновления панели остаётся в Настройках (basic stable + expert channel).
// Статические проверки структуры + Node DOM/fakefetch behavioural-тест ядра expert.

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func expertHTML(t *testing.T) string {
	t.Helper()
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// cardHasExpert находит карточку по заголовку (heading) и проверяет, что
// ближайший предшествующий <div class="card p-5..."> несёт data-expert.
func cardHasExpert(html, heading string) bool {
	hi := strings.Index(html, heading)
	if hi < 0 {
		return false
	}
	before := html[:hi]
	ci := strings.LastIndex(before, `class="card p-5`)
	if ci < 0 {
		return false
	}
	di := strings.LastIndex(before[:ci], "<div")
	if di < 0 {
		return false
	}
	return strings.Contains(before[di:ci], "data-expert")
}

// detailsHasExpert проверяет, что <details>, содержащий heading, несёт data-expert.
func detailsHasExpert(html, heading string) bool {
	hi := strings.Index(html, heading)
	if hi < 0 {
		return false
	}
	before := html[:hi]
	di := strings.LastIndex(before, "<details")
	if di < 0 {
		return false
	}
	tagEnd := strings.Index(html[di:], ">")
	if tagEnd < 0 {
		return false
	}
	return strings.Contains(html[di:di+tagEnd], "data-expert")
}

// fnBody вырезает тело функции/региона по якорям start..end (end исключается).
func fnBody(html, startAnchor, endAnchor string) string {
	s := strings.Index(html, startAnchor)
	if s < 0 {
		return ""
	}
	e := strings.Index(html[s:], endAnchor)
	if e < 0 {
		return html[s:]
	}
	return html[s : s+e]
}

// TestExpertModeStructure — статическая политика: что скрыто в basic, что доступно,
// где update-вход, отсутствие шорткатов, сохранение basic-бизнес-операций.
func TestExpertModeStructure(t *testing.T) {
	html := expertHTML(t)

	// 1. Footer: никакого прямого install-шортката; текст версии сохранён.
	footS := strings.Index(html, "sidebar-footer")
	footE := strings.Index(html[footS:], "</aside>")
	footer := html[footS : footS+footE]
	if strings.Contains(footer, "panel-update-badge") {
		t.Error("footer still has panel-update-badge install shortcut")
	}
	if strings.Contains(footer, `onclick="applyPanelUpdate()"`) {
		t.Error("footer still has applyPanelUpdate() install shortcut")
	}
	if !strings.Contains(footer, "XKIT {{.Version}}") {
		t.Error("footer version text removed — must stay non-clickable")
	}

	// 2. Мобильная шапка/низ: плавающий install-бейдж убран.
	if strings.Contains(html, `id="mobile-update-badge"`) {
		t.Error("mobile floating update badge still present")
	}

	// 3. checkPanelUpdate не генерирует прямых install-шорткатов;
	// nav-version остаётся индикатором Настроек (без onclick install).
	cp := fnBody(html, "async function checkPanelUpdate()", "function panelUpdateShowError")
	if strings.Contains(cp, `onclick="applyPanelUpdate()"`) {
		t.Error("checkPanelUpdate still renders direct applyPanelUpdate() install shortcuts")
	}
	if !strings.Contains(cp, "nav-version") {
		t.Error("nav-version settings indicator removed — must stay as non-install badge")
	}

	// 4. Настройки: рабочий panel-update entry (basic stable + expert channel),
	// переиспользует существующий worker (startPanelDownload/installPanelUpdate).
	if !strings.Contains(html, "quickPanelUpdate") {
		t.Error("basic quickPanelUpdate() entry missing in settings")
	}
	if !strings.Contains(html, `id="panel-update-status"`) {
		t.Error("settings panel-update status target missing")
	}
	if !strings.Contains(html, `id="panel-update-stable-btn"`) {
		t.Error("settings stable update button missing")
	}
	if !strings.Contains(html, `onclick="quickPanelUpdate()"`) {
		t.Error("stable update button not wired to quickPanelUpdate()")
	}
	// expert channel selector gated data-expert внутри settings
	setS := strings.Index(html, `<section id="settings"`)
	setE := strings.Index(html[setS:], `<section id="logs"`)
	settings := html[setS : setS+setE]
	if !strings.Contains(settings, `data-expert`) || !strings.Contains(settings, `onclick="applyPanelUpdate()"`) {
		t.Error("expert channel selector (applyPanelUpdate) missing or not data-expert in settings")
	}
	// basic stable button НЕ data-expert (виден в basic)
	if !strings.Contains(settings, `id="panel-update-stable-btn" onclick="quickPanelUpdate()"`) {
		// tolerate attribute order: also accept reversed
		if !strings.Contains(settings, `onclick="quickPanelUpdate()"`) {
			t.Error("basic stable update button not present in settings")
		}
	}

	// 5. Карточка «Версии компонентов» (component tuning) → expert.
	if !cardHasExpert(html, "Версии компонентов") {
		t.Error("component versions card not gated data-expert")
	}

	// 6. Весь REALITY scan-карточка → expert (не только заголовок).
	if !cardHasExpert(html, `data-i18n="mask_scan"`) {
		t.Error("REALITY scan card not wholly gated data-expert")
	}

	// 7. Технические admin-карточки в Настройках → expert.
	for _, h := range []string{"BBR + TCP-буферы", "Firewall (UFW)", "Fail2ban", "Перезапуск сервисов"} {
		if !cardHasExpert(html, h) {
			t.Errorf("admin card %q not gated data-expert", h)
		}
	}

	// 8. Webhook details (для продвинутых) → expert.
	if !detailsHasExpert(html, `data-i18n="webhook_adv"`) {
		t.Error("webhook advanced details not gated data-expert")
	}

	// 9. openNodeHub: doFailover/nodeReboot/nodeVersions → expert;
	// toggleNode/deleteNodeUI (управление) остаются basic.
	hub := fnBody(html, "async function openNodeHub(", "let passportPollTimer")
	for _, exp := range []string{
		`data-expert style="display:none;color:var(--warn)" onclick="doFailover(${idArg})"`,
		`data-expert style="display:none" onclick="nodeReboot(${idArg}`,
		`data-expert style="display:none" onclick="nodeVersions(${idArg})"`,
	} {
		if !strings.Contains(hub, exp) {
			t.Errorf("openNodeHub expert control missing data-expert: %s", exp)
		}
	}
	if strings.Contains(hub, `data-expert style="display:none" onclick="toggleNode(${idArg},${!enabled})"`) {
		t.Error("node toggle must remain available outside expert mode")
	}
	management := strings.Index(hub, `onclick="toggleNode(`)
	if management < 0 || !strings.Contains(hub[management:], `actionTile('trash','deleteNodeUI',{id,name},tr('Удалить ноду','Delete node'),{text:true})`) {
		t.Error("node removal must be a labeled action in basic management")
	}
	// транспорт/MTU/survey-секция целиком expert (единственный ${sec}-div с data-expert).
	if !strings.Contains(hub, `data-expert style="display:none" class="${sec}">`) {
		t.Error("transport/MTU/survey section not gated data-expert")
	}
	// priority/price и capacity → expert; name/country/expiry/note остаются basic.
	if !strings.Contains(hub, `data-expert style="display:none" class="grid grid-cols-2 gap-2">`) {
		t.Error("priority/price inputs not gated data-expert")
	}
	if !strings.Contains(hub, `data-expert style="display:none"><label class="text-xs muted">${en?'Capacity`) {
		t.Error("capacity input not gated data-expert")
	}
	if !strings.Contains(hub, `value="${escHtml(name)}"`) {
		t.Error("node name input (basic) broken")
	}

	// 10. openAddNode: transport-селектор → expert (default xhttp-reality сохранён).
	addN := fnBody(html, "function openAddNode(){", "function hint(")
	if !strings.Contains(addN, `data-expert style="display:none"><label class="block text-sm mb-1">${en?'Connection type'`) {
		t.Error("add-node transport selector not gated data-expert")
	}
	// TestNodeTunnelChoices runs the generator and checks the first option in both locales.
	if !strings.Contains(addN, `<select name="tunnel" class="panel-field">${nodeTunnelOptions('reality')}</select>`) {
		t.Error("add-node form must use the shared provisioning options")
	}

	// 11. openClientSettings: client MTU-блок → expert; value из me.mtu (сохранённый override).
	clSet := fnBody(html, "async function openClientSettings(", "async function unlinkDevice(")
	if !strings.Contains(clSet, `data-expert style="display:none" class="p-3 rounded-lg cell border bd">
      <div class="text-sm font-medium mb-2"><svg class="icon"><use href="#ic-chart"/></svg> MTU`) {
		t.Error("client MTU block not gated data-expert")
	}
	if !strings.Contains(clSet, `placeholder="1280" value="${curMTU||''}"`) {
		t.Error("client MTU input does not show saved override (curMTU) on open")
	}
	if !strings.Contains(html, "const curMTU=me?(me.mtu||0):0") {
		t.Error("curMTU from me.mtu not declared")
	}
	// basic-бизнес клиента остаются
	for _, b := range []string{"cl-days-left", "cl-quota", "hwid-lim", "ar-mode", "cl-note", "cl-squad", "cl-protos", "genClaimLink"} {
		if !strings.Contains(clSet, b) {
			t.Errorf("client basic control %q removed", b)
		}
	}

	// 12. awgRow: changeAWGVersion → expert; tgRows: telemt update/install → expert.
	awg := fnBody(html, "function awgRow(a){", "function tgRows(")
	if !regexp.MustCompile(`<select data-expert style="[^"]*display:none[^"]*" onchange="changeAWGVersion`).MatchString(awg) {
		t.Error("AWG version selector not gated data-expert")
	}
	tg := fnBody(html, "function tgRows(t){", "async function toggleTGProto(")
	if !regexp.MustCompile(`<button data-expert style="[^"]*display:none[^"]*" onclick="updateTelemt\(\)`).MatchString(tg) {
		t.Error("telemt update/install button not gated data-expert")
	}

	// 13. renderDoctorDetails: fixable buttons → expert; applyExpert после рендера.
	doc := fnBody(html, "function renderDoctorDetails(){", "function toggleDoctorDetails()")
	if !regexp.MustCompile(`<button data-expert style="[^"]*display:none[^"]*" onclick="doctorFix\(`).MatchString(doc) {
		t.Error("doctor fix button not gated data-expert")
	}
	if !strings.Contains(doc, "applyExpert()") {
		t.Error("renderDoctorDetails does not call applyExpert() after dynamic render")
	}

	// 14. Balancer: ручные move-кнопки (desktop table + mobile cards) → expert;
	// карта/статус остаются basic.
	balS := strings.Index(html, `if(id==='bal'){loadBalancerSettings()`)
	balE := strings.Index(html[balS:], "if(id==='clients'){stopClientActivity()")
	bal := html[balS : balS+balE]
	// две move-кнопки (table + cards) обёрнуты data-expert
	if c := strings.Count(bal, `data-expert style="display:none"><button onclick="moveAssignment(`); c < 2 {
		t.Errorf("balancer move buttons not wrapped data-expert (got %d, want >=2)", c)
	}

	// 15. Загрузка persisted expert_mode при старте + синхронизация toggles;
	// false/empty учитывается явно (truthySetting без guard на пустую строку).
	if !strings.Contains(html, "async function initExpertMode()") {
		t.Error("initExpertMode() startup loader missing")
	}
	if !strings.Contains(html, "applyLang();loadScreen('dash');initExpertMode()") {
		t.Error("startup does not call initExpertMode() at boot (after dashboard invoke)")
	}
	if !strings.Contains(html, "if(id==='settings'){initExpertMode();}") {
		t.Error("loadScreen settings does not delegate to initExpertMode()")
	}
	if !strings.Contains(html, "expertMode=truthySetting(d.value);applyExpert();") {
		t.Error("initExpertMode does not normalize empty/false via truthySetting")
	}

	// 16. Контракт сохранения: скрытое поле не disabled.
	if strings.Contains(hub, `ns-priority"`) {
		// input ns-priority должен оставаться редактируемым (не disabled) даже когда скрыт
		nsPri := fnBody(hub, `id="ns-priority"`, `>`)
		if strings.Contains(nsPri, "disabled") {
			t.Error("ns-priority input disabled — hidden fields must stay editable for save handler")
		}
	}
}

// extractExpertCoreJS вырезает applyExpert + (expertMode+truthySetting+toggleExpert).
func extractExpertCoreJS(t *testing.T) string {
	t.Helper()
	html := expertHTML(t)
	aS := strings.Index(html, "function applyExpert(){")
	aE := strings.Index(html[aS:], "function show(id){")
	if aS < 0 || aE < 0 {
		t.Fatal("applyExpert not found")
	}
	apply := html[aS : aS+aE]
	bS := strings.Index(html, "let expertMode=false;")
	bE := strings.Index(html[bS:], "async function toggleProtocol(")
	if bS < 0 || bE < 0 {
		t.Fatal("expertMode/toggleExpert block not found")
	}
	core := html[bS : bS+bE]
	return apply + "\n" + core
}

const expertModeNodeScript = `const assert = require('node:assert/strict');

// --- Fake DOM ---
const registry = {};
function makeEl(id, attrs) {
  const el = Object.assign({
    id: id, innerHTML: '', textContent: '', className: '', style: {}, dataset: {},
    disabled: false, checked: false, value: '', _listeners: {},
    appendChild() {}, remove() {}, addEventListener(t, fn) { this._listeners[t] = fn; },
    querySelectorAll() { return []; },
  }, attrs || {});
  registry[id] = el;
  return el;
}
const allEls = [];
function reg(el) { allEls.push(el); return el; }
const document = {
  getElementById(id) { return registry[id] || null; },
  querySelectorAll(sel) {
    if (sel === '[data-expert]') return allEls.filter(e => e.dataset.expert !== undefined);
    if (sel === '[data-noexpert]') return allEls.filter(e => e.dataset.noexpert !== undefined);
    return [];
  },
};

// --- Fake fetch ---
const fetchLog = [];
async function fetch(url, opts) {
  fetchLog.push({ url, opts });
  return { ok: true, status: 200, json: async () => ({ ok: true }), text: async () => '' };
}

// --- Globals ---
const BASE = '';
let locale = 'ru';
function askPanel() { return true; }
function toast() {}

// build elements: data-expert, data-noexpert, two inputs with saved values, checkboxes
const expInput = reg(makeEl('ns-priority', { value: '7' })); expInput.dataset.expert = '';
const noexpInput = reg(makeEl('xray-text', { value: '26.0.0' })); noexpInput.dataset.noexpert = '';
reg(makeEl('expert-toggle', { checked: false }));
reg(makeEl('expert-toggle-mob', { checked: false }));

__EXPERT_CORE_JS__

async function run() {
  // RED-GREEN: applyExpert toggles visibility + syncs checkboxes, never touches values.
  expertMode = false; applyExpert();
  assert.equal(expInput.style.display, 'none', 'data-expert hidden in basic');
  assert.equal(noexpInput.style.display, '', 'data-noexpert visible in basic');
  assert.equal(registry['expert-toggle'].checked, false, 'desktop toggle synced off');
  assert.equal(registry['expert-toggle-mob'].checked, false, 'mobile toggle synced off');
  assert.equal(expInput.value, '7', 'expert input value preserved (basic)');
  assert.equal(noexpInput.value, '26.0.0', 'non-expert input value preserved (basic)');

  expertMode = true; applyExpert();
  assert.equal(expInput.style.display, '', 'data-expert visible in expert');
  assert.equal(noexpInput.style.display, 'none', 'data-noexpert hidden in expert');
  assert.equal(registry['expert-toggle'].checked, true, 'desktop toggle synced on');
  assert.equal(registry['expert-toggle-mob'].checked, true, 'mobile toggle synced on');
  assert.equal(expInput.value, '7', 'expert input value preserved (expert)');
  assert.equal(noexpInput.value, '26.0.0', 'non-expert input value preserved (expert)');

  // toggleExpert posts ONLY expert_mode — no service/config mutations, no value reset.
  fetchLog.length = 0;
  await toggleExpert(true);
  const posts = fetchLog.filter(f => f.opts && f.opts.method === 'POST');
  assert.equal(posts.length, 1, 'toggleExpert ON must POST exactly once');
  assert.ok(posts[0].url.includes('/api/settings'), 'POST must target /api/settings');
  const bodyOn = JSON.parse(posts[0].opts.body);
  assert.equal(bodyOn.key, 'expert_mode', 'POST body key=expert_mode');
  assert.equal(bodyOn.value, '1', 'POST body value=1 for expert ON');
  assert.equal(expInput.value, '7', 'no value reset after toggleExpert ON');

  fetchLog.length = 0;
  await toggleExpert(false);
  const posts2 = fetchLog.filter(f => f.opts && f.opts.method === 'POST');
  assert.equal(posts2.length, 1, 'toggleExpert OFF must POST exactly once');
  const bodyOff = JSON.parse(posts2[0].opts.body);
  assert.equal(bodyOff.value, '', 'POST body value empty for expert OFF');
  assert.equal(expInput.value, '7', 'no value reset after toggleExpert OFF');

  // truthySetting normalization: '1'/1/true/'on'/'yes' → true; '0'/''/false/'off' → false.
  assert.equal(truthySetting('1'), true);
  assert.equal(truthySetting(1), true);
  assert.equal(truthySetting(true), true);
  assert.equal(truthySetting('on'), true);
  assert.equal(truthySetting('yes'), true);
  assert.equal(truthySetting('0'), false);
  assert.equal(truthySetting(''), false);
  assert.equal(truthySetting(false), false);
  assert.equal(truthySetting('off'), false);

  console.log('ALL EXPERT BEHAVIOR TESTS PASS');
  process.exit(0);
}
run().catch(e => { console.error('TEST FAIL:', e.message); process.exit(1); });
`

// TestExpertModeBehaviorNode — behavioral: applyExpert visibility/checkbox/value
// preservation + toggleExpert posts only expert_mode (no mutations, no reset).
func TestExpertModeBehaviorNode(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("Node.js required for expert behavior test")
	}
	js := extractExpertCoreJS(t)
	full := strings.ReplaceAll(expertModeNodeScript, "__EXPERT_CORE_JS__", js)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(full)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Node expert behavior test failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ALL EXPERT BEHAVIOR TESTS PASS") {
		t.Fatalf("expert behavior tests did not pass:\n%s", out)
	}
	t.Logf("expert behavior: %s", out)
}

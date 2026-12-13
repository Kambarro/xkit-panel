package main

// TDD тесты UI выбора main/dev канала панели.
// Используют Node.js с fake DOM + fake fetch для проверки поведения JS.
// Метаданные только через textContent/dataset — никаких API строк в innerHTML/onclick.

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// extractPanelUpdateJS — вырезает JS функции panel update из index.html.
func extractPanelUpdateJS(t *testing.T) string {
	t.Helper()
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function applyPanelUpdate()")
	end := strings.Index(html, "function panelUpdateShowError")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("applyPanelUpdate или panelUpdateShowError не найден")
	}
	// Включаем panelUpdateShowError и installPanelUpdate (они нужны для полноты)
	end2 := strings.Index(html[end:], "async function runDoctor()")
	if end2 < 0 {
		end2 = strings.Index(html[end:], "\nasync function ")
	}
	if end2 > 0 {
		end = end + end2
	}
	return html[start:end]
}

// panelUpdateChannelTestNodeScript — Node script с fake DOM/fetch для тестов.
const panelUpdateChannelTestNodeScript = `
const assert = require('node:assert/strict');

// --- Fake DOM ---
const elements = {};
function makeEl(id) {
  const el = {
    id: id, innerHTML: '', textContent: '', className: '', style: {},
    dataset: {}, disabled: false, onclick: null,
    _children: [], _listeners: {},
    appendChild(c) { this._children.push(c); },
    after(c) { this._after = c; },
    remove() { this._removed = true; },
    addEventListener(type, fn) { this._listeners[type] = fn; },
    querySelectorAll() { return []; },
  };
  elements[id] = el;
  return el;
}
const document = {
  getElementById(id) { return elements[id] || null; },
  createElement(tag) {
    return {
      tagName: tag, innerHTML: '', textContent: '', className: '',
      style: {}, dataset: {}, disabled: false, onclick: null,
      _children: [], _listeners: {},
      appendChild(c) { this._children.push(c); },
      after(c) { this._after = c; },
      remove() { this._removed = true; },
      addEventListener(type, fn) { this._listeners[type] = fn; },
    };
  },
  querySelectorAll(sel) {
    // Return channel buttons when selector matches
    if (sel === '#panel-update-channels button') {
      return [
        { dataset: { channel: 'main' }, style: {}, onclick: null },
        { dataset: { channel: 'dev' }, style: {}, onclick: null },
      ];
    }
    if (sel === '#panel-update-releases button') {
      return Object.values(elements).filter(e => e.dataset && e.dataset.tag);
    }
    return [];
  },
};

// --- Fake fetch ---
const fetchLog = [];
let fetchResponses = {};
function setFetchResponses(resps) { fetchResponses = resps; }
async function fetch(url, opts) {
  fetchLog.push({ url, opts });
  const key = Object.keys(fetchResponses).find(k => url.includes(k));
  if (key) {
    const resp = fetchResponses[key];
    return {
      ok: resp.ok !== false,
      status: resp.ok === false ? resp.status || 500 : 200,
      json: async () => resp.body,
      text: async () => typeof resp.body === 'string' ? resp.body : JSON.stringify(resp.body),
    };
  }
  return { ok: false, status: 404, json: async () => ({ error: 'not found' }), text: async () => 'not found' };
}

// --- Globals ---
const BASE = '';
let locale = 'ru';
function modal(html) {
  // Parse the modal HTML and create elements with IDs
  const idMatches = html.matchAll(/id="([^"]+)"/g);
  for (const m of idMatches) {
    makeEl(m[1]);
  }
}
function toast() {}

// --- Extracted JS (injected by Go test) ---
__PANEL_UPDATE_JS__

// --- Tests ---
async function runTests() {
  // Test 1: loadPanelReleases('main') fetches correct URL, renders stable tags
  makeEl('panel-update-releases');
  makeEl('panel-update-installed');
  makeEl('panel-update-progress');
  setFetchResponses({
    '/api/system/panel-update/releases': {
      body: {
        current: '7.0.0',
        installed: { version: '7.0.0', channel: 'main', commit: 'abc123def456', dirty: false },
        stable: ['8.0.0', '7.5.0'],
        dev: [],
        channel: 'main',
      },
    },
  });

  await loadPanelReleases('main');

  // Check fetch URL includes channel=main
  const releaseFetch = fetchLog.find(f => f.url.includes('/api/system/panel-update/releases'));
  assert.ok(releaseFetch, 'loadPanelReleases should fetch releases endpoint');
  assert.ok(releaseFetch.url.includes('channel=main'), 'URL must include channel=main');

  // Check installed metadata uses textContent (not innerHTML)
  const instEl = elements['panel-update-installed'];
  assert.ok(instEl.textContent.includes('7.0.0'), 'installed version must be in textContent');
  assert.ok(instEl.textContent.includes('main'), 'installed channel must be in textContent');
  assert.ok(instEl.textContent.includes('abc123de'), 'installed short commit must be in textContent');
  assert.equal(instEl.innerHTML, '', 'installed metadata must NOT use innerHTML');

  // Check releases rendered as buttons with dataset.tag
  const releasesEl = elements['panel-update-releases'];
  assert.ok(releasesEl._children.length >= 2, 'should render at least 2 release buttons');
  const firstBtn = releasesEl._children[0];
  assert.equal(firstBtn.textContent, '8.0.0', 'first tag should be 8.0.0');
  assert.equal(firstBtn.dataset.tag, '8.0.0', 'dataset.tag must store the tag');
  assert.equal(firstBtn.innerHTML, '', 'tag button must NOT use innerHTML for tag value');
  assert.ok(firstBtn._listeners.click, 'tag button must have click listener (addEventListener)');

  console.log('Test 1 PASS: main channel releases rendered correctly');

  // Test 2: Empty dev list shows honest message
  fetchLog.length = 0;
  elements['panel-update-releases']._children = [];
  elements['panel-update-releases'].textContent = '';
  setFetchResponses({
    '/api/system/panel-update/releases': {
      body: {
        current: '7.0.0',
        installed: { version: '7.0.0', channel: 'main', commit: 'abc', dirty: false },
        stable: ['8.0.0'],
        dev: [],
        channel: 'dev',
      },
    },
  });

  makeEl('panel-update-download');
  await loadPanelReleases('dev');
  assert.equal(elements['panel-update-download']._removed,true,'channel switch must revoke the previous channel selection');

  const devFetch = fetchLog.find(f => f.url.includes('/api/system/panel-update/releases'));
  assert.ok(devFetch.url.includes('channel=dev'), 'URL must include channel=dev');
  const devEl = elements['panel-update-releases'];
  assert.ok(devEl.textContent.includes('Нет опубликованных сборок'), 'empty dev list must show honest message');

  console.log('Test 2 PASS: empty dev list shows honest message');

  // Test 3: XSS — malicious tag in API response uses textContent, not innerHTML
  fetchLog.length = 0;
  elements['panel-update-releases']._children = [];
  elements['panel-update-releases'].textContent = '';
  elements['panel-update-releases'].innerHTML = '';
  setFetchResponses({
    '/api/system/panel-update/releases': {
      body: {
        current: '7.0.0',
        installed: { version: '7.0.0', channel: 'main', commit: 'abc', dirty: false },
        stable: ['<img src=x onerror=alert(1)>'],
        dev: [],
        channel: 'main',
      },
    },
  });

  await loadPanelReleases('main');

  const xssEl = elements['panel-update-releases'];
  const xssBtn = xssEl._children[0];
  assert.equal(xssBtn.textContent, '<img src=x onerror=alert(1)>', 'textContent must contain raw tag');
  assert.equal(xssBtn.innerHTML, '', 'innerHTML must be empty — no XSS injection');
  assert.equal(xssBtn.dataset.tag, '<img src=x onerror=alert(1)>', 'dataset.tag stores raw tag safely');

  console.log('Test 3 PASS: XSS payload in tag handled safely via textContent/dataset');

  // Test 4: Dirty build marker visible
  fetchLog.length = 0;
  elements['panel-update-installed'].textContent = '';
  setFetchResponses({
    '/api/system/panel-update/releases': {
      body: {
        current: '7.0.0-dev.1',
        installed: { version: '7.0.0-dev.1', channel: 'dev', commit: 'xyz789abc', dirty: true },
        stable: [],
        dev: ['7.0.0-dev.1'],
        channel: 'dev',
      },
    },
  });

  await loadPanelReleases('dev');
  const dirtyEl = elements['panel-update-installed'];
  assert.ok(dirtyEl.textContent.includes('dirty'), 'dirty build must be marked in textContent');

  console.log('Test 4 PASS: dirty build marker visible');

  // Test 5: selectPanelRelease creates download button with selected tag
  elements['panel-update-releases']._children = [];
  elements['panel-update-releases'].textContent = '';
  setFetchResponses({
    '/api/system/panel-update/releases': {
      body: {
        current: '7.0.0', installed: { version: '7.0.0', channel: 'main', commit: 'abc', dirty: false },
        stable: ['8.0.0', '7.5.0'], dev: [], channel: 'main',
      },
    },
  });
  await loadPanelReleases('main');
  selectPanelRelease('main', '7.5.0', false);
  const dlBtn = elements['panel-update-progress']?._after;
  assert.ok(dlBtn, 'download button must be created after progress');
  assert.ok(dlBtn.textContent.includes('7.5.0'), 'download button text must include selected tag');
  assert.ok(dlBtn._listeners.click, 'download button must have click listener');

  console.log('Test 5 PASS: selectPanelRelease creates download button with pinned tag');

  // Test 6: startPanelDownload POSTs {channel, tag}
  fetchLog.length = 0;
  setFetchResponses({
    '/api/system/panel-update': {
      body: { ok: true, status: 'downloading', version: '8.0.0', channel: 'main' },
    },
    '/api/system/panel-update/status': {
      body: { status: 'ready', version: '8.0.0', channel: 'main' },
    },
  });
  // Don't actually await the full polling loop — just check the POST
  startPanelDownload('main', '8.0.0', false).catch(() => {});
  await new Promise(r => setTimeout(r, 100));
  const postFetch = fetchLog.find(f => f.url.includes('/api/system/panel-update') && f.opts && f.opts.method === 'POST');
  assert.ok(postFetch, 'startPanelDownload must POST to panel-update');
  const body = JSON.parse(postFetch.opts.body);
  assert.equal(body.channel, 'main', 'POST body must include channel=main');
  assert.equal(body.tag, '8.0.0', 'POST body must include pinned tag=8.0.0');

  console.log('Test 6 PASS: startPanelDownload POSTs {channel, tag}');

  console.log('ALL TESTS PASS');
  process.exit(0);
}

runTests().catch(e => { console.error('TEST FAIL:', e.message); process.exit(1); });
`

func TestPanelUpdateChannelUI(t *testing.T) {
	js := extractPanelUpdateJS(t)
	fullScript := strings.ReplaceAll(panelUpdateChannelTestNodeScript, "__PANEL_UPDATE_JS__", js)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(fullScript)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Node DOM test failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ALL TESTS PASS") {
		t.Fatalf("Node tests did not pass:\n%s", out)
	}
	t.Logf("Node DOM test output:\n%s", out)
}

// TestPanelUpdateChannelUISyntax — проверка JS syntax всех новых функций.
func TestPanelUpdateChannelUISyntax(t *testing.T) {
	js := extractPanelUpdateJS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", "try{new Function("+strconvQuote(js)+");console.log('SYNTAX OK')}catch(e){console.error('FAIL:',e.message);process.exit(1)}")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("JS syntax error in panel update UI: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "SYNTAX OK") {
		t.Fatalf("JS syntax check failed:\n%s", out)
	}
}

// strconvQuote — helper to safely quote JS string for node -e.
func strconvQuote(s string) string {
	// Use JSON.stringify equivalent
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		default:
			if r < 0x20 {
				b.WriteString("\\u00")
				const hex = "0123456789abcdef"
				b.WriteByte(hex[r>>4])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

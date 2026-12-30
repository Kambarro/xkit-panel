package main

import (
	"context"
	"crypto/rand"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Real browser → embedded template → owner session → router → SQLite. The
// fixture only serves the template and DNS management; no system changes.
func TestDNSPolicyBrowserHTTP(t *testing.T) {
	if os.Getenv("XKIT_UI_CHROMIUM") == "" {
		t.Skip("requires XKIT_UI_CHROMIUM")
	}
	db := filepath.Join(t.TempDir(), "panel.db")
	t.Setenv("XKIT_DB", db)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "node1", Name: "Fixture node", Host: "node.invalid", Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	before := st.DNSSettings()
	manager := auth.New(st)
	pass := rand.Text()
	if _, err = manager.EnsureAdmin("fixture", pass); err != nil {
		t.Fatal(err)
	}
	if err = manager.ChangePassword("fixture", pass); err != nil {
		t.Fatal(err)
	}
	app := api.NewServer(st, nil, "test", "panel.invalid")
	app.SetAuth(manager)
	router := manager.Require("/login", app.Router())
	tmpl := template.Must(template.ParseFS(webFS, "web/index.html"))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /lab/{$}", func(w http.ResponseWriter, r *http.Request) {
		if !manager.Login(w, r, "fixture", pass) {
			t.Error("login")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := tmpl.Execute(w, map[string]string{"Theme": "dark", "Locale": "ru", "Base": "/lab"}); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{"policy", "targets"} {
		mux.Handle("POST /lab/api/server/dns/"+path, http.StripPrefix("/lab", router))
	}
	web := httptest.NewServer(mux)
	defer web.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 42*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `
 const {chromium}=require('playwright'),assert=require('node:assert/strict');
 (async()=>{
 const browser=await chromium.launch({executablePath:process.env.XKIT_UI_CHROMIUM});
 try{
 const page=await browser.newPage({viewport:{width:390,height:850},serviceWorkers:'block'});
 const calls=[],errors=[],origin=process.argv[1];page.setDefaultTimeout(7500);
 const fixture=k=>({'setup-status':{complete:true},dashboard:{nodes:[]},nodes:[],'settings?key=expert_mode':{value:''}}[k]||{});
 page.on('pageerror',err=>errors.push(err.message));
 await page.route('**/*',async r=>{
  const u=new URL(r.request().url()),k=u.pathname.replace('/lab/api/','');
  if(u.origin!==origin)return r.abort();
  if(u.pathname==='/lab/'||k==='server/dns/targets')return r.continue();
  if(k==='server/dns/policy'){calls.push(r.request().postDataJSON().action);return r.continue()}
  if(k==='panel-snapshot')return r.fulfill({json:{results:u.searchParams.getAll('read').map(x=>({status:200,body:fixture(x)}))}});
  return r.fulfill({json:fixture(k+u.search)});
 });
 await page.goto(origin+'/lab/');await page.evaluate(()=>show('settings'));
 await page.click('[data-group=server-dns] > summary');await page.click('#dns-targets-load');
 await page.locator('#dns-targets').getByText('Fixture node',{exact:true}).waitFor();
 await page.click('#exit-dns-load');await page.selectOption('#exit-dns-target','common');await page.selectOption('#exit-dns-mode','custom');
 await page.fill('#exit-dns-servers','9.9.9.9\n1.1.1.1');await page.click('#exit-dns-preview');await page.locator('#decision-message').waitFor();
 assert.deepEqual(calls,['status','preview']);await page.click('dialog.decision .accept');
 await page.locator('#exit-dns-msg').getByText(/Шаблон сохранён/).waitFor();
 assert.equal(calls.filter(v=>v==='apply').length,1);assert.ok(calls.includes('result'));assert.equal(calls.at(-1),'status');assert.deepEqual(errors,[]);
 } finally {await browser.close()}
 })().catch(e=>{console.error(e);process.exitCode=1});`, web.URL)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("browser policy: %v %s", err, out)
	}
	saved, err := st.ExitDNSPolicy()
	if err != nil || !slices.Equal(saved.Common, []string{"9.9.9.9", "1.1.1.1"}) || len(saved.Master) != 0 {
		t.Fatal("wrong policy after browser confirmation")
	}
	if values, err := st.EffectiveExitDNS("node1"); err != nil || len(values) != 0 || !reflect.DeepEqual(before, st.DNSSettings()) {
		t.Fatal("template changed node or subscription")
	}
}

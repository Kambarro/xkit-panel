package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeExpiryDatePriority(t *testing.T) {
	got, err := nodeExpiry("2027-01-02", 1)
	want := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC).Unix()
	if err != nil || got != want {
		t.Fatalf("expiry=%d/%v, want %d", got, err, want)
	}
	if got, err := nodeExpiry("", 0); err != nil || got != 0 {
		t.Fatalf("empty expiry=%d/%v", got, err)
	}
	if _, err := nodeExpiry("02.01.2027", 0); err == nil {
		t.Fatal("invalid date accepted")
	}
}

func TestNodeSettingsExpiryDate(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "node", Country: "NL", Host: "node.example", Expiry: 123, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st}
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/settings", bytes.NewBufferString(body))
		s.nodeSettings(rec, req)
		return rec
	}
	if rec := post(`{"id":"n1","expiry_date":"2027-01-02"}`); rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	n := s.getNode("n1")
	want := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC).Unix()
	if n.Expiry != want {
		t.Fatalf("expiry=%d, want %d", n.Expiry, want)
	}
	if rec := post(`{"id":"n1","expiry_date":""}`); rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d", rec.Code)
	}
	if got := s.getNode("n1").Expiry; got != 0 {
		t.Fatalf("cleared expiry=%d", got)
	}
	if rec := post(`{"id":"n1","expiry_date":"bad"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status=%d", rec.Code)
	}
}

func TestAddNodeExpiryDateAndProvisionFailure(t *testing.T) {
	st := testStoreAPI(t)
	dir := t.TempDir()
	stub := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s := &Server{store: st}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/add", bytes.NewBufferString(`{"country":"NL","host":"node.example","ssh_key":"/tmp/key","expiry_days":1,"expiry_date":"2027-01-02"}`))
	s.addNode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Node store.Node `json:"node"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	want := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC).Unix()
	if response.Node.Expiry != want {
		t.Fatalf("expiry=%d, want %d", response.Node.Expiry, want)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		provisionJobs.Lock()
		status := provisionJobs.items[response.Node.ID]
		provisionJobs.Unlock()
		if status.Done {
			if status.Step != 1 || status.Error == "" {
				t.Fatalf("failure status=%#v", status)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("provision status not finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Ёмкость ноды: сохраняется через настройки; >100000 → 400.
func TestNodeSettingsCapacity(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "n1", Name: "node", Country: "NL", Host: "node.example", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st}
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.nodeSettings(rec, httptest.NewRequest(http.MethodPost, "/api/nodes/settings", bytes.NewBufferString(body)))
		return rec
	}
	if rec := post(`{"id":"n1","capacity":40}`); rec.Code != http.StatusOK {
		t.Fatalf("capacity=40: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if n := s.getNode("n1"); n == nil || n.Capacity != 40 {
		t.Fatalf("capacity=%v, want 40", n)
	}
	if rec := post(`{"id":"n1","capacity":100001}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("capacity=100001: status=%d, want 400", rec.Code)
	}
	// сохранение других полей не сбрасывает ёмкость
	if rec := post(`{"id":"n1","name":"node2"}`); rec.Code != http.StatusOK {
		t.Fatalf("name: status=%d", rec.Code)
	}
	if n := s.getNode("n1"); n.Capacity != 40 {
		t.Fatalf("capacity reset to %d after name save", n.Capacity)
	}
}

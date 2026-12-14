package api

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestClientsReadFailure(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"totals", `ALTER TABLE traffic_totals RENAME TO hidden_totals`},
		{"periods", `ALTER TABLE traffic_hourly RENAME TO hidden_hourly`},
		{"clients", `ALTER TABLE clients RENAME TO hidden_clients`},
		{"client scan", `UPDATE clients SET enabled='bad' WHERE email='z'`},
		{"total scan", `INSERT INTO traffic_totals(kind,id,up_bytes) VALUES ('client','z','bad')`},
		{"period scan", `INSERT INTO traffic_hourly(kind,id,hour,up,down) VALUES ('client','z',unixepoch(),1.5,0)`},
		{"period iteration", `INSERT INTO traffic_hourly(kind,id,hour,up,down) VALUES ('client','a',unixepoch(),1,0),('client','z',unixepoch(),9223372036854775807,0),('client','z',unixepoch()-3600,1,0)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := testStoreAPI(t)
			s := NewServer(st, nil, "test", "test.local")
			for _, id := range []string{"a", "z"} {
				if err := st.UpsertClient(store.Client{Email: id, UUID: id, SubID: id}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.DB().Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.clients(w, httptest.NewRequest("GET", "/api/clients", nil))
			if w.Code != 503 || w.Body.String() != "clients unavailable\n" {
				t.Fatalf("got %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestClientsReadCancel(t *testing.T) {
	for _, path := range []string{"/api/clients", "/api/clients/activity"} {
		t.Run(path, func(t *testing.T) {
			st := testStoreAPI(t)
			router := NewServer(st, nil, "test", "test.local").Router()
			db := st.DB()
			conn, err := db.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := httptest.NewRecorder()
			done := make(chan struct{})
			before := db.Stats().WaitCount
			go func() {
				defer close(done)
				router.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", path, nil))
			}()
			defer func() { conn.Close(); <-done }()
			deadline := time.Now().Add(time.Second)
			for db.Stats().WaitCount == before {
				if time.Now().After(deadline) {
					t.Fatal("request did not wait for DB")
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			select {
			case <-done:
				if w.Code != 503 {
					t.Fatalf("got %d %s", w.Code, w.Body)
				}
			case <-time.After(time.Second):
				t.Fatal("request still waiting after cancellation")
			}
		})
	}
}

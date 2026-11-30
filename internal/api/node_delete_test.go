package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// На боевой БД node_samples и awg_cascades имеют FK на nodes. В миграциях
// старых установок FK нет, поэтому воспроизводим боевую схему на тестовой БД.
func addNodeReferenceFKs(t *testing.T, st *store.Store) {
	t.Helper()
	_, err := st.DB().Exec(`
PRAGMA foreign_keys=OFF;
ALTER TABLE node_samples RENAME TO node_samples_plain;
CREATE TABLE node_samples (
 ts INTEGER NOT NULL,
 node_id TEXT NOT NULL REFERENCES nodes(id),
 ok INTEGER NOT NULL DEFAULT 0,
 latency_ms REAL NOT NULL DEFAULT 0,
 load_pct REAL NOT NULL DEFAULT 0,
 clients INTEGER NOT NULL DEFAULT 0
);
INSERT INTO node_samples SELECT * FROM node_samples_plain;
DROP TABLE node_samples_plain;
ALTER TABLE awg_cascades RENAME TO awg_cascades_plain;
CREATE TABLE awg_cascades (
 node_id TEXT PRIMARY KEY REFERENCES nodes(id),
 port INTEGER NOT NULL DEFAULT 51821,
 master_priv TEXT NOT NULL,
 master_pub TEXT NOT NULL,
 node_pub TEXT NOT NULL,
 params TEXT NOT NULL DEFAULT '{}',
 master_ip TEXT NOT NULL DEFAULT '10.9.0.2',
 subnet TEXT NOT NULL DEFAULT '10.9.0.0/24',
 enabled INTEGER NOT NULL DEFAULT 1
);
INSERT INTO awg_cascades SELECT * FROM awg_cascades_plain;
DROP TABLE awg_cascades_plain;
PRAGMA foreign_keys=ON;
`)
	if err != nil {
		t.Fatalf("FK fixture: %v", err)
	}
}

func TestDeleteNodeCleansAllReferences(t *testing.T) {
	st := testStoreAPI(t)
	addNodeReferenceFKs(t, st)
	const nodeID = "node-nl-test"
	const email = "client@example.com"
	if err := st.UpsertNode(store.Node{
		ID: nodeID, Name: "NL test", Country: "NL", Host: "node.example.com",
		Port: 443, Health: "alive", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{
		Email: email, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Country: "NL", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(store.Assignment{
		Email: email, Country: "NL", NodeID: nodeID, RuleTag: "c:" + email + ":nl",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNodeSample(store.NodeSample{
		Ts: time.Now().Unix(), NodeID: nodeID, OK: true, LatencyMs: 20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGCascade(store.AWGCascade{
		NodeID: nodeID, MasterPriv: "private", MasterPub: "master",
		NodePub: "node", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddTrafficDelta("node", nodeID, 100, 200); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkNodeNotification("node:"+nodeID, "offline", "1"); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/delete", strings.NewReader(`{"id":"`+nodeID+`"}`))
	srv.deleteNode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteNode: code=%d body=%s", rec.Code, rec.Body.String())
	}

	checks := map[string]string{
		"nodes":              `SELECT COUNT(*) FROM nodes WHERE id='` + nodeID + `'`,
		"assignments":        `SELECT COUNT(*) FROM assignments WHERE node_id='` + nodeID + `'`,
		"node_samples":       `SELECT COUNT(*) FROM node_samples WHERE node_id='` + nodeID + `'`,
		"awg_cascades":       `SELECT COUNT(*) FROM awg_cascades WHERE node_id='` + nodeID + `'`,
		"traffic_totals":     `SELECT COUNT(*) FROM traffic_totals WHERE kind='node' AND id='` + nodeID + `'`,
		"traffic_hourly":     `SELECT COUNT(*) FROM traffic_hourly WHERE kind='node' AND id='` + nodeID + `'`,
		"node_notifications": `SELECT COUNT(*) FROM node_notifications WHERE node_key='node:` + nodeID + `'`,
	}
	for table, query := range checks {
		var count int
		if err := st.DB().QueryRow(query).Scan(&count); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s: осталось %d строк", table, count)
		}
	}
	if got := rec.Body.String(); !strings.Contains(got, `"deleted":"`+nodeID+`"`) {
		t.Errorf("ответ удаления: %s", got)
	}
}

package store

import (
	"strings"
	"testing"
)

func TestExitDNSFingerprintLocalMTU(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertNode(Node{ID: "edge", Enabled: true, Host: "edge.example"}); err != nil {
		t.Fatal(err)
	}
	for _, mtu := range []int{0, MTUMin, MTUMax, MTUMax + 1} {
		if _, err := st.DB().Exec(`UPDATE nodes SET mtu=? WHERE id='edge'`, mtu); err != nil {
			t.Fatal(err)
		}
		st.SetDefaultNodeMTU(1280)
		fp, err := st.ExitDNSFingerprint("edge")
		if err != nil {
			t.Fatal(err)
		}
		st.SetDefaultNodeMTU(1340)
		updated, err := st.ExitDNSFingerprint("edge")
		if err != nil {
			t.Fatal(err)
		}
		if (fp == updated) != (mtu >= MTUMin && mtu <= MTUMax) {
			t.Fatalf("mtu=%d: fingerprint ignores wrong MTU source", mtu)
		}
	}
	st.SetNodeMTU("edge", 1360)
	fp, err := st.ExitDNSFingerprint("edge")
	if err != nil {
		t.Fatal(err)
	}
	proof := ExitDNSProof{Op: strings.Repeat("B", 26), Old: strings.Repeat("1", 64), Candidate: strings.Repeat("2", 64), Target: strings.Repeat("3", 64), Fingerprint: fp}
	d, err := st.BeginExitDNS("edge", ExitDNSPolicy{}, ExitDNSPolicy{}, nil, proof, "good")
	if err != nil {
		t.Fatal(err)
	}
	st.SetDefaultNodeMTU(1320)
	if err := st.VoteExitDNS(d, ExitDNSPolicy{}, "good"); err != nil {
		t.Fatal(err)
	}
	st.SetDefaultNodeMTU(1300)
	if err := st.ResolveExitDNS(d, "good", true); err != nil {
		t.Fatal(err)
	}
}

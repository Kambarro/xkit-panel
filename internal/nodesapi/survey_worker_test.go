package nodesapi

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Mirror the panel's early worker branch in the isolated test executable.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == SurveyAWGWorker {
		os.Exit(RunSurveyAWG(os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

// Cancel while an actual throwaway AWG client is dialing a blackholed peer.
// A local peer can see the first packet but must never receive the private key.
func TestSurveyAWGChildCancellation(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	_, cfg, err := awgProbeConfig(1280)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var result SurveyResult
	go func() {
		done <- measureAWG(ctx, "127.0.0.1", sock.LocalAddr().(*net.UDPAddr).Port, cfg, "00112233445566778899aabbccddeeff", false, &result)
	}()
	sock.SetReadDeadline(time.Now().Add(4 * time.Second))
	var buf [2048]byte
	if _, _, err = sock.ReadFromUDP(buf[:]); err != nil {
		t.Fatal(err)
	}
	// The UDP endpoint belongs to the worker, not to the panel.
	children := 0
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		raw, _ := os.ReadFile("/proc/self/task/" + task.Name() + "/children")
		for _, pid := range strings.Fields(string(raw)) {
			if _, e := strconv.Atoi(pid); e != nil {
				continue
			}
			argv, _ := os.ReadFile("/proc/" + pid + "/cmdline")
			if strings.Contains(string(argv), "--survey-awg-worker") {
				children++
				if strings.Contains(string(argv), cfg.PrivKey) {
					t.Error("sensitive argument")
				}
			}
		}
	}
	cancel()
	select {
	case e := <-done:
		if e == nil || result.OK {
			t.Fatal("cancelled survey succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker stuck")
	}
	if children != 1 {
		t.Fatalf("found %d isolated survey workers, want 1", children)
	}
}

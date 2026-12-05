package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestInsertClientIfAbsentSerializesDuplicateEmail(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const workers = 12
	start := make(chan struct{})
	created := make(chan string, workers)
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			uuid := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
			ok, err := st.InsertClientIfAbsent(Client{
				Email: "race@xkit.local", UUID: uuid, SubID: fmt.Sprintf("sub-%d", i), Enabled: true,
			})
			if err != nil {
				errCh <- err
				return
			}
			if ok {
				created <- uuid
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(created)
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent insert: %v", err)
	}

	var winner string
	for uuid := range created {
		if winner != "" {
			t.Fatal("more than one concurrent request inserted the same email")
		}
		winner = uuid
	}
	if winner == "" {
		t.Fatal("no request inserted the client")
	}
	got, err := st.GetClient("race@xkit.local")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.UUID != winner {
		t.Fatalf("stored client was overwritten: winner=%q stored=%+v", winner, got)
	}
	if deleted, err := st.DeleteClientIfCredentials("race@xkit.local", winner, "not-the-subid"); err != nil {
		t.Fatal(err)
	} else if deleted {
		t.Fatal("rollback with mismatched credentials deleted the client")
	}
	if got, err := st.GetClient("race@xkit.local"); err != nil || got == nil || got.UUID != winner {
		t.Fatalf("client changed after mismatched rollback: client=%+v err=%v", got, err)
	}
}

package demo

import (
	"os"
	"testing"
	"time"
)

// WTM_DEMO_OUT=file go test ./demo writes the demo history to a file.
func TestHistory(t *testing.T) {
	p := os.Getenv("WTM_DEMO_OUT")
	if p == "" {
		p = t.TempDir() + "/access.log"
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := History(f, 4, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.Stat(); st.Size() < 1e6 {
		t.Fatalf("only %d bytes", st.Size())
	}
}

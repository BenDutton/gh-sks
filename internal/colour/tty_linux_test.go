package colour

import (
	"os"
	"testing"
)

// /dev/null is a character device but not a terminal, so it gets no colour.
func TestDevNullIsNotATerminal(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	if enabled(f, env(nil)) {
		t.Fatal("colour enabled for /dev/null")
	}
}

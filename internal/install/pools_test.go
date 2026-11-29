package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Only the list of mining pools this version ships is installed from next to
// aba.exe: one of anyone else's making could send any name to the trap.
func TestOurPools(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "minertrap", "miner-pools.txt"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	os.WriteFile(good, real, 0o644)
	if b, err := ourPools(good); err != nil || string(b) != string(real) {
		t.Errorf("the shipped list: %v", err)
	}
	planted := filepath.Join(dir, "planted.txt")
	os.WriteFile(planted, append(append([]byte{}, real...), []byte("github.com\n")...), 0o644)
	if _, err := ourPools(planted); !errors.Is(err, errNotOurPools) {
		t.Errorf("a list with github.com added: %v, want refused", err)
	}
	if _, err := ourPools(filepath.Join(dir, "none.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no list: %v", err)
	}
}

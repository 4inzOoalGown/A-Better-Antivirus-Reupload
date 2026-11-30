package minertrap

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestPoolsSHA256(t *testing.T) {
	b, err := os.ReadFile(PoolsFileName)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != PoolsSHA256 {
		t.Fatalf("miner-pools.txt changed: set PoolsSHA256 in pools_sum.go to %s", got)
	}
}

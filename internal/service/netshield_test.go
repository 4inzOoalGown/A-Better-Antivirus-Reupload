package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
)

// NetShield and the miner trap share one DNS listener: one address.
func TestOneDNSAddress(t *testing.T) {
	if netshield.Addr != minertrap.Addr {
		t.Fatalf("netshield.Addr %s, minertrap.Addr %s", netshield.Addr, minertrap.Addr)
	}
}

package baits

import "testing"

// TestDamagedStoreListFailsSafe: with storelist.bin unreadable, ABA says so
// and still works out the stores from the baits' own files.
func TestDamagedStoreListFailsSafe(t *testing.T) {
	bad := storeListBinFile(t)
	bad[len(bad)/2] ^= 0xff
	setStoreList(bad)
	defer setStoreList(storeListBin)
	if StoreListErr() == nil {
		t.Fatal("no error reported")
	}
	stores := RealStores(storeUser(t), nil)
	if len(stores) == 0 {
		t.Fatal("no stores at all")
	}
	if _, ok := find(stores, "ssh"); ok {
		t.Error("extra stores without a list")
	}
	if c, ok := find(stores, "chrome-profile"); ok && len(c.Files) != 0 {
		t.Errorf("chrome store has files without a list: %q", c.Files)
	}
	if _, ok := find(stores, "exodus"); !ok {
		t.Error("no Exodus store: the baits' own stores should still be there")
	}
}

package baits

import (
	_ "embed"
	"runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// storelist.bin is storelist.txt scrambled (storelist.go says why).
//
//go:embed storelist.bin
var storeListBin []byte

// The lists, read from storelist.bin when the program starts (stores.go
// uses them as Windows and Linux builds use theirs, written out in Go).
var (
	chromiumSecrets, firefoxSecrets []string
	storeExtra                      []extraSpec
	storeListErr                    error
)

func init() { setStoreList(storeListBin) }

// setStoreList reads the lists from bin. If they can't be read (they're
// compiled in, so only a broken build would do that), the stores are still
// worked out from the baits' own files: just without a browser's other
// secrets and without the extra stores. StoreListErr says so.
func setStoreList(bin []byte) {
	l, err := readStoreList(bin)
	chromiumSecrets, firefoxSecrets, storeExtra, storeListErr = l.Chromium, l.Firefox, l.Extra, err
}

// StoreListErr is why the list of real stores' files couldn't be read, or
// nil. The flight recorder then watches less than it should; the service
// logs this and doctor reports it.
func StoreListErr() error { return storeListErr }

// extraStores are real stores no bait stands in for: the keys in your own
// .ssh folder, your AWS keys, the Mac's own password store (the login
// keychain), and Safari's cookies.
func extraStores(u config.UserInfo) []Store {
	return extraStoresFor(storeList{Extra: storeExtra}, runtime.GOOS, u)
}

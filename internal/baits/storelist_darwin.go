package baits

import _ "embed"

// storelist.bin is storelist.txt scrambled (storelist.go says why).
//
//go:embed storelist.bin
var storeListBin []byte

func storeListText() ([]byte, error) { return unpackStoreList(storeListBin) }

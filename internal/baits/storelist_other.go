//go:build !darwin

package baits

import _ "embed"

// storelist.txt as it is: only macOS builds carry it scrambled (storelist.go
// says why).
//
//go:embed storelist.txt
var storeListTxt []byte

func storeListText() ([]byte, error) { return storeListTxt, nil }

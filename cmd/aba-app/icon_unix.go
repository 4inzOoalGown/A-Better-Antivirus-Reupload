//go:build linux || darwin

package main

import _ "embed"

// appIcon is the window's icon on Linux (the same picture as the Windows
// app's and the launcher entry's).
//
//go:embed winres/icon.png
var appIcon []byte

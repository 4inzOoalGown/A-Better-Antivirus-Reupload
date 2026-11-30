//go:build linux || darwin

package main

import (
	"os/user"
	"path/filepath"
)

// prefsFile: in the person's own settings folder (the app runs as them),
// found from the user database, not from the environment (sudo, when the
// service started the app, may have left another HOME).
func prefsFile() string {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" || u.HomeDir == "/" {
		return ""
	}
	return filepath.Join(u.HomeDir, configDir, "ABA", "app-prefs.json")
}

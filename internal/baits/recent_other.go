//go:build !linux

package baits

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// recentDir is where Windows keeps a shortcut to each file you opened. macOS
// keeps its recent items in lists of its own that ABA doesn't edit.
func recentDir(u config.UserInfo) string {
	if runtime.GOOS == "windows" && u.RoamingAppData != "" {
		return filepath.Join(u.RoamingAppData, `Microsoft\Windows\Recent`)
	}
	return ""
}

// RecentHits counts the Recent-files shortcuts that point at baits, and
// names where they are ("" when this system keeps no such folder).
func RecentHits(u config.UserInfo, baitPaths map[string]string) (int, string) {
	dir := recentDir(u)
	if dir == "" {
		return 0, ""
	}
	n := 0
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
				if _, hit := baitPaths[paths.Key(LnkTarget(b))]; hit {
					n++
				}
			}
		}
	}
	return n, dir
}

// CleanRecentFor removes the Recent-files shortcuts to baits (see CleanRecent).
func CleanRecentFor(u config.UserInfo, baitPaths map[string]string) []string {
	if recentDir(u) == "" {
		return nil
	}
	return CleanRecent(u.RoamingAppData, baitPaths)
}

//go:build !windows

package baits

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// CleanRecent: only Windows keeps Recent-files shortcuts (see
// recent_windows.go).
func CleanRecent(config.UserInfo, map[string]string) []string { return nil }

// RecentToBaits: nothing of the kind here.
func RecentToBaits(config.UserInfo, map[string]string) []string { return nil }

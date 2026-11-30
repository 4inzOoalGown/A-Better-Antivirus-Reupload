//go:build !windows

package safefile

// Look is Windows only for now (only Windows lists a caught host program's
// payload and add-ons).
func Look(path string, o Options) Facts { return Facts{Skip: SkipFailed} }

// Exists is Windows only for now.
func Exists(path string) bool { return false }

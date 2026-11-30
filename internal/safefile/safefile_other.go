//go:build !windows

package safefile

// Look is Windows only for now (only Windows lists a caught host program's
// payload and add-ons).
func Look(path string, o Options) Facts { return Facts{Skip: SkipFailed} }

// Probe is Windows only for now.
func Probe(path string) (found bool, skip string) { return false, "" }

// ID is Windows only for now.
func ID(path string) (string, bool) { return "", false }

// Stat is Windows only for now.
func Stat(path string) (id string, size int64, mtime int64, skip string) { return "", 0, 0, SkipFailed }

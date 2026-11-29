//go:build !windows

package install

// SpareCallingApp: there's no desktop app here (see app_windows.go).
func SpareCallingApp() bool { return false }

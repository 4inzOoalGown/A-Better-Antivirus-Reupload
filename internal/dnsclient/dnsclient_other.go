//go:build !windows

// Package dnsclient tells Windows' DNS Client service that its name rules
// changed. Elsewhere there's nothing to tell.
package dnsclient

// Refresh does nothing here.
func Refresh(policy bool) {}

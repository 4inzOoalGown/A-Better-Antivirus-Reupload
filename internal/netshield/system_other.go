//go:build !windows && !linux

package netshield

import (
	"errors"
	"net/netip"
)

// macOS (and anything else): not yet. macOS has no catch-all resolver
// setting that the system itself takes away when the program that set it
// dies, and NetShield never changes a computer's DNS without that guarantee
// (docs/netshield.md, "macOS").

// Supported reports whether NetShield works on this system.
func Supported() bool { return false }

// Unsupported says why it doesn't.
func Unsupported() string { return "NetShield isn't available on this system yet" }

func Conflict() string { return "" }

func Engage(fallback []netip.Addr) (bool, error) { return false, errors.New(Unsupported()) }

func Disengage() (bool, error) { return false, nil }

func Engaged() (bool, string) { return false, "" }

func Discover() (Upstreams, error) { return Upstreams{}, errors.New(Unsupported()) }

func FailOpenGuard() string { return "" }

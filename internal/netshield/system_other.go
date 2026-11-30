//go:build !windows && !linux && !darwin

package netshield

import (
	"errors"
	"net/netip"
)

// Anything but Windows, Linux and macOS: not available. NetShield never
// changes a computer's DNS without a fail-open mechanism tested on it.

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

// Lost says why the switch went away by itself ("" here: only macOS's
// guard can end on its own).
func Lost() string { return "" }

// PrepareAddr and ReleaseAddr: the loopback address is always there.
func PrepareAddr(a netip.Addr) error         { return nil }
func ReleaseAddr(a netip.Addr) (bool, error) { return false, nil }

// RunGuard is macOS's guard process.
func RunGuard() error { return errors.New("only on macOS") }

var macSays map[string]string

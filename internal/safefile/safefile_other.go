//go:build !windows

package safefile

import (
	"errors"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Look is Windows only for now (only Windows lists a caught host program's
// payload and add-ons).
func Look(path string, o Options) Facts { return Facts{Skip: SkipFailed} }

// Probe is Windows only for now.
func Probe(path string) (found bool, skip string) { return false, "" }

// ID is Windows only for now.
func ID(path string) (string, bool) { return "", false }

// Stat is Windows only for now.
func Stat(path string) (id string, size int64, mtime int64, skip string) { return "", 0, 0, SkipFailed }

// FinalPath is Windows only.
func FinalPath(path string) (string, error) { return "", errors.New("not on this system") }

// Signature checks path's signature by name here (no safefile yet), within d.
func Signature(path string, d time.Duration) provenance.Result {
	r, ok := Bounded(d, func() provenance.Result { return provenance.Verify(path) })
	if !ok {
		return provenance.Result{Unknown: true, Error: "not checked: checking it took too long"}
	}
	return r
}

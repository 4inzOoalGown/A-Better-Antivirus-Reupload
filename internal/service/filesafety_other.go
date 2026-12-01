//go:build !windows

package service

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

var (
	selfHashOnce sync.Once
	selfHash     string
	cliHash      string
	selfSize     int64
	cliSize      int64
	hashCacheMu  sync.Mutex
	hashCache    = map[string]string{}
)

// isSelf: by SHA-256. The installed CLI counts too: on macOS it isn't byte
// for byte the service's program, because signing the app bundle changes
// the bundle's main program.
func (s *server) isSelf(image string) bool {
	selfHashOnce.Do(func() {
		selfHash, _ = procinfo.FileSHA256(s.selfExe)
		cliHash, _ = procinfo.FileSHA256(s.cliExe)
		if fi, err := os.Stat(s.selfExe); err == nil {
			selfSize = fi.Size()
		}
		if fi, err := os.Stat(s.cliExe); err == nil {
			cliSize = fi.Size()
		}
	})
	// A file of another size is never read (a program padded to gigabytes
	// would cost seconds before its freeze).
	if fi, err := os.Stat(image); err != nil || (fi.Size() != selfSize && fi.Size() != cliSize) {
		return false
	}
	h := s.Hash(image)
	return h != "" && (h == selfHash || h == cliHash)
}

// hashFile returns a file's SHA-256, cached by path, size and modification time.
func (s *server) hashFile(image string) string {
	key := strings.ToLower(image)
	if fi, err := os.Stat(image); err == nil {
		key += fmt.Sprintf("|%d|%d", fi.Size(), fi.ModTime().UnixNano())
	}
	if id, ok := paths.FileID(image); ok {
		key += "|" + id
	}
	hashCacheMu.Lock()
	h, ok := hashCache[key]
	hashCacheMu.Unlock()
	if !ok {
		h, _ = procinfo.FileSHA256(image)
		hashCacheMu.Lock()
		hashCache[key] = h
		hashCacheMu.Unlock()
	}
	return h
}

func (s *server) verifyFile(p string) provenance.Result { return provenance.Verify(p) }

func (s *server) verifyLong(p string, d time.Duration) provenance.Result {
	return safefile.Signature(p, d) // (by name here: see safefile_other.go)
}

func rememberHash(safefile.Facts) {}

func (s *server) sideLoaded(pid uint32, image string, _ time.Duration) (dll, why, unsure string) {
	d, _ := procinfo.SideLoaded(pid, image, func(p string) bool { return provenance.Verify(p).Valid })
	if d != "" {
		why = "nothing vouches for it"
	}
	return d, why, ""
}

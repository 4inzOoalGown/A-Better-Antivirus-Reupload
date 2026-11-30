// Package safefile looks at a file a caught program named (the DLL it ran,
// a module it loaded) without letting that program steer ABA's service:
//
//   - only a plain path on a local drive: never another computer (a UNC or
//     WebDAV path would make Windows sign in there as this computer), a
//     device or a pipe;
//   - never through a link: a junction or symbolic link anywhere in the
//     path stops the look (one could lead to another computer, a pipe or a
//     bait under another name);
//   - never waiting on another program: a file someone holds an oplock on
//     (a frozen stealer would never let go) is left alone;
//   - one handle, opened once: what is fingerprinted and checked for a
//     signature is the file that was opened, whatever happens to the name;
//   - ABA's own baits are recognised by the file itself (its ID), not its
//     name, before anything is read: a hard link or another path to a bait
//     is still a bait.
//
// The callers also bound the time a look may take (it runs after the alert
// is out, never before).
package safefile

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Facts is what a look found.
type Facts struct {
	ID   string // the file's identity (paths.FileID's form), "" if not opened
	Size int64
	// Bait is the ID of the bait it is ("" none): then nothing was read.
	Bait      string
	SHA256    string             // "" when not read (too big, too slow, or Skip)
	Signature *provenance.Result // nil when not checked
	// Skip says in words why ABA didn't look at it ("" when it did).
	Skip string
	// Missing: there's no such file.
	Missing bool
	// Zone is its download mark (the Zone.Identifier stream), read through
	// the same handle (nil: none, or not read).
	Zone []byte
}

// Options bound a look.
type Options struct {
	MaxHash  int64     // bigger files aren't fingerprinted or checked
	Deadline time.Time // stop reading then (zero: no deadline)
	// Bait names the bait a file ID is ("" none). May be nil.
	Bait func(id string) string
	// NoHash: only the signature (and the download mark); NoSignature: only
	// the fingerprint.
	NoHash, NoSignature bool
}

// Words for Facts.Skip.
const (
	SkipLink    = "it's reached through a link, so ABA didn't follow it"
	SkipHeld    = "another program is holding it, so ABA didn't wait for it"
	SkipBig     = "too big to fingerprint"
	SkipSlow    = "reading it took too long"
	SkipRemote  = "on another computer (or not a plain file): ABA didn't look at it"
	SkipNoDrive = "not on a drive letter, so ABA didn't look at it"
	SkipCloud   = "stored in the cloud, not downloaded, so ABA didn't read it"
	SkipOldWin  = "ABA can't look at it safely on this version of Windows"
	SkipNotFile = "not a plain file"
	SkipFailed  = "ABA couldn't open it"
)

// Remote reports whether p names a file on another computer (a UNC or
// WebDAV path, or the network redirector's device), as opposed to a
// device on this one.
func Remote(p string) bool {
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, `\\?\unc\`), strings.HasPrefix(l, `\device\mup\`), strings.HasPrefix(l, `\??\unc\`):
		return true
	case strings.HasPrefix(l, `\\?\`), strings.HasPrefix(l, `\\.\`), strings.HasPrefix(l, `\??\`), strings.HasPrefix(l, `\device\`):
		return false
	}
	return strings.HasPrefix(l, `\\`)
}

// NotLocalWord is why a path that isn't on a drive letter wasn't looked at.
func NotLocalWord(p string) string {
	if Remote(p) {
		return SkipRemote
	}
	return SkipNoDrive
}

// cloudTag reports whether a reparse tag is a cloud file's (OneDrive and
// other cloud storage placeholders: IO_REPARSE_TAG_CLOUD and _CLOUD_1-F).
func cloudTag(tag uint32) bool { return tag&0xFFFF0FFF == 0x9000001A }

// Cloud-file attributes: its contents aren't on this PC.
const cloudAttrs = 0x1000 | 0x40000 | 0x400000 // OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS

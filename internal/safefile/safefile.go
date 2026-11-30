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
}

// Options bound a look.
type Options struct {
	MaxHash  int64     // bigger files aren't fingerprinted or checked
	Deadline time.Time // stop reading then (zero: no deadline)
	// Bait names the bait a file ID is ("" none). May be nil.
	Bait func(id string) string
}

// Words for Facts.Skip.
const (
	SkipLink    = "it's reached through a link, so ABA didn't follow it"
	SkipHeld    = "another program is holding it, so ABA didn't wait for it"
	SkipBig     = "too big to fingerprint"
	SkipSlow    = "reading it took too long"
	SkipRemote  = "on another computer (or not a plain file): ABA didn't look at it"
	SkipNotFile = "not a plain file"
	SkipFailed  = "ABA couldn't open it"
)

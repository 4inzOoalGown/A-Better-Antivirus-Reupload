package autopsy

import "os"

// baitTwins tells, without reading anything, whether a file is a bait under
// another name (a hard link to it): the CLI's autopsy (Case.NoBaitReads)
// must never open a bait, and a stealer can stage its loot as hard links.
// Only files the size of a bait are compared, by file identity (on Windows
// an attribute-only open that doesn't follow links: no read of either file).
type baitTwins []os.FileInfo

func newBaitTwins(baitFiles map[string]string) baitTwins {
	var out baitTwins
	for p := range baitFiles {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, fi)
		}
	}
	return out
}

// is reports whether the file at p is one of the baits. A file that can't
// even be looked at counts as one: better left unopened.
func (t baitTwins) is(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil {
		return true
	}
	for _, b := range t {
		if b.Size() == fi.Size() && os.SameFile(b, fi) {
			return true
		}
	}
	return false
}

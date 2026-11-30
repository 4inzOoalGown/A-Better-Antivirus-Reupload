//go:build !windows

package procinfo

// CurrentDir is the folder a process runs in ("" where unknown).
func CurrentDir(pid uint32) string { return WorkingDir(pid) }

// Modules would list the libraries loaded in pid: Windows only for now.
func Modules(pid uint32) (files []string, complete bool) { return nil, false }

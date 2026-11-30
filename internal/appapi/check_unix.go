package appapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// macOS's and Linux's side of check.go: absolute paths with "/". Plain
// string work like the Windows checks (tested on every system); the CLI
// checks the rest where it plants a bait (in your home folder, no links on
// the way, a file of yours: baits.CustomPath).

// unixSystemDirs are folders a bait never goes in: the system's, programs'
// and ABA's own (whatever links the system has between them).
var unixSystemDirs = []string{
	"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/run", "/sbin", "/sys", "/usr", "/var",
	"/opt", "/snap", "/srv", "/root", "/lost+found", "/tmp",
	"/System", "/Library", "/Applications", "/private", "/Volumes", "/cores", "/Network",
}

// unixPath checks an absolute path: "/…", no "." or ".." parts, no doubled
// or trailing "/", no backslash (it isn't a separator here, and only
// confuses), no wildcards unless wild.
func unixPath(what, p string, wild bool) error {
	if err := plainText(what, p, 1024); err != nil {
		return err
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%s has to be a full path, starting with /", what)
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("%s has a character a path shouldn't have (\\)", what)
	}
	if !wild && strings.ContainsAny(p, "*?[") {
		return fmt.Errorf("%s can't have * or ?", what)
	}
	parts := strings.Split(p[1:], "/")
	for i, part := range parts {
		if part == "" && i == len(parts)-1 {
			return fmt.Errorf("%s has to end in a file name", what)
		}
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%s has an odd part (%q)", what, part)
		}
	}
	return nil
}

func customBaitPathUnix(p string) error {
	if err := unixPath("the file", p, false); err != nil {
		return err
	}
	if strings.Count(p, "/") < 3 {
		return errors.New("a bait goes in a folder of yours, like /home/you/Documents/…")
	}
	low := strings.ToLower(p) // macOS ignores case
	for _, d := range unixSystemDirs {
		if strings.HasPrefix(low, strings.ToLower(d)+"/") {
			return errors.New("a bait can't go in the system's or programs' own folders: somewhere in your home folder")
		}
	}
	for _, d := range []string{paths.InstallDir(), paths.DataDir()} {
		if d = strings.TrimRight(strings.ToLower(d), "/"); len(d) > 1 && strings.HasPrefix(low, d+"/") {
			return errors.New("a bait can't go in ABA's own folders")
		}
	}
	return nil
}

func ignorePatternUnix(pattern string) error {
	what := "the program's path"
	if strings.HasPrefix(pattern, "**/") {
		if err := plainText(what, pattern, 1024); err != nil {
			return err
		}
		if strings.Contains(pattern, `\`) {
			return fmt.Errorf("%s has a character a path shouldn't have (\\)", what)
		}
	} else if err := unixPath(what, pattern, true); err != nil {
		return err
	}
	name := pattern[strings.LastIndexByte(pattern, '/')+1:]
	literal := strings.NewReplacer("*", "", "?", "", "[", "", "]", "").Replace(name)
	if strings.HasPrefix(name, "*") || len(literal) < 3 || strings.TrimLeft(literal, ".") != literal {
		return errors.New("the pattern has to name the program (…/backup, not …/*)")
	}
	return nil
}

//go:build !windows

package undo

import (
	"io/fs"
	"os"
	"path/filepath"
)

// listDir lists a folder without opening anything in it.
func listDir(dir string) ([]Meta, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0, len(es))
	for _, e := range es {
		fi, err := e.Info()
		if err != nil {
			continue // gone meanwhile
		}
		out = append(out, metaOf(fi))
	}
	return out, nil
}

func metaOf(fi fs.FileInfo) Meta {
	m := Meta{Name: fi.Name(), Dir: fi.IsDir(), Regular: fi.Mode().IsRegular(), Size: fi.Size(), Mod: fi.ModTime()}
	m.Change, m.Birth = times(fi)
	if fi.Mode()&fs.ModeSymlink != 0 {
		m.Skip = "a link"
		m.Dir = false
	}
	return m
}

// openRead opens a file to read it, never through a link at its end.
func openRead(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|oNoFollow, 0)
}

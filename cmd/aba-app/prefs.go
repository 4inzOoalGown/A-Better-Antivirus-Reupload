//go:build windows || linux || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

// Prefs is how the app looks: its theme, its language and its text size
// (Settings › Display). Nothing in it changes what ABA does. Where it's kept
// is the system's business (prefsFile): on Windows the app's admin-only
// folder (the full view runs as an administrator: it never writes where
// the person's programs could point it elsewhere), on macOS and Linux the
// person's own settings folder (the app runs as them there).
type Prefs struct {
	// Theme: "system" (follow the system's light or dark), "dark", "light".
	Theme string `json:"theme"`
	// Lang: "system" (the system's language, if ABA has it) or one of
	// i18n.Languages.
	Lang string `json:"lang"`
	// Zoom: the text size, in percent (100 to 200).
	Zoom int `json:"zoom"`
}

var zooms = []int{100, 125, 150, 175, 200}

func defaultPrefs() Prefs { return Prefs{Theme: "system", Lang: "system", Zoom: 100} }

// valid reports whether every field is one the page offers.
func (p Prefs) valid() bool {
	okTheme := p.Theme == "system" || p.Theme == "dark" || p.Theme == "light"
	okLang := p.Lang == "system" || i18n.Supported(p.Lang)
	okZoom := false
	for _, z := range zooms {
		okZoom = okZoom || p.Zoom == z
	}
	return okTheme && okLang && okZoom
}

// clean is p with anything it can't be put back to its default, field by
// field (a file from a newer version, or edited by hand).
func (p Prefs) clean() Prefs {
	d := defaultPrefs()
	if (Prefs{Theme: p.Theme, Lang: d.Lang, Zoom: d.Zoom}).valid() {
		d.Theme = p.Theme
	}
	if (Prefs{Theme: d.Theme, Lang: p.Lang, Zoom: d.Zoom}).valid() {
		d.Lang = p.Lang
	}
	if (Prefs{Theme: d.Theme, Lang: d.Lang, Zoom: p.Zoom}).valid() {
		d.Zoom = p.Zoom
	}
	return d
}

// loadPrefs reads the prefs at path. Missing, unreadable, too big or
// broken: the defaults.
func loadPrefs(path string) Prefs {
	if path == "" {
		return defaultPrefs()
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return defaultPrefs()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return defaultPrefs()
	}
	var p Prefs
	if json.Unmarshal(b, &p) != nil {
		return defaultPrefs()
	}
	return p.clean()
}

// savePrefs writes p at path, whole or not at all.
func savePrefs(path string, p Prefs) error {
	if !p.valid() {
		return os.ErrInvalid
	}
	b, _ := json.MarshalIndent(p, "", "  ")
	tmp := path + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// resolveLang is the language the app speaks: the one picked, or the
// system's.
func resolveLang(p Prefs, system []string) string {
	if p.Lang != "system" && i18n.Supported(p.Lang) {
		return p.Lang
	}
	return i18n.Match(system)
}

// prefsDir makes sure the folder for path is there (the person's own
// settings folder on macOS and Linux; on Windows it's the app's folder,
// there already).
func prefsDir(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0o700)
}

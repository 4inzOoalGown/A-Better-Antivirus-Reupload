//go:build windows || linux || darwin

package main

import (
	"sync"

	"github.com/wailsapp/wails/v2/pkg/options"
)

// The page's look (Prefs) as the bridge carries it. One copy per app,
// loaded before the window opens (its colour follows the theme).
type looks struct {
	mu     sync.Mutex
	file   string
	p      Prefs
	system []string // the system's languages
	theme  string   // the system's theme when the app started ("dark", "light")
}

func newLooks() *looks {
	l := &looks{file: prefsFile(), system: systemLanguages(), theme: systemTheme()}
	l.p = loadPrefs(l.file)
	return l
}

// lang is the language the app speaks now.
func (l *looks) lang() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return resolveLang(l.p, l.system)
}

func (l *looks) prefs() Prefs {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.p
}

// dark reports whether the window starts dark (before the page draws).
func (l *looks) dark() bool {
	p := l.prefs()
	if p.Theme == "system" {
		return l.theme != "light"
	}
	return p.Theme == "dark"
}

// PrefsResult is what SetPrefs says: whether they're kept (false: they
// hold until the app closes) and the language the app speaks now.
type PrefsResult struct {
	Saved bool   `json:"saved"`
	Lang  string `json:"lang"`
}

// set takes new prefs from the page (checked: only what Settings offers)
// and keeps them if this app may (canSave).
func (l *looks) set(theme, lang string, zoom int, canSave bool) PrefsResult {
	p := Prefs{Theme: theme, Lang: lang, Zoom: zoom}
	if !p.valid() {
		return PrefsResult{Saved: false, Lang: l.lang()}
	}
	l.mu.Lock()
	l.p = p
	file := l.file
	l.mu.Unlock()
	saved := false
	if canSave && file != "" {
		saved = prefsDir(file) == nil && savePrefs(file, p) == nil
	}
	return PrefsResult{Saved: saved, Lang: l.lang()}
}

// windowColour is the window's colour before the page draws: the page's
// background in its theme (style.css --bg).
func windowColour(dark bool) *options.RGBA {
	if dark {
		return &options.RGBA{R: 11, G: 12, B: 11, A: 255}
	}
	return &options.RGBA{R: 238, G: 242, B: 238, A: 255}
}

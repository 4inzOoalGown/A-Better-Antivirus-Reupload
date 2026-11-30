//go:build windows || linux || darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrefsOnlyWhatSettingsOffers(t *testing.T) {
	for _, p := range []Prefs{{"system", "system", 100}, {"dark", "de", 200}, {"light", "pt-BR", 125}} {
		if !p.valid() {
			t.Errorf("%+v should be valid", p)
		}
	}
	for _, p := range []Prefs{{"", "system", 100}, {"blue", "en", 100}, {"dark", "pt", 100}, {"dark", "en", 110}, {"dark", "../x", 100}, {"dark", "en", 0}} {
		if p.valid() {
			t.Errorf("%+v should be refused", p)
		}
	}
	if got := (Prefs{"light", "xx", 999}).clean(); got != (Prefs{"light", "system", 100}) {
		t.Errorf("clean kept what it shouldn't: %+v", got)
	}
}

func TestPrefsKeptWholeAndReadBack(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "prefs.json")
	if got := loadPrefs(f); got != defaultPrefs() {
		t.Fatalf("no file: %+v, want the defaults", got)
	}
	want := Prefs{"light", "fr", 150}
	if err := savePrefs(f, want); err != nil {
		t.Fatal(err)
	}
	if got := loadPrefs(f); got != want {
		t.Fatalf("read back %+v, want %+v", got, want)
	}
	if err := savePrefs(f, Prefs{"pink", "fr", 150}); err == nil {
		t.Fatal("saved invalid prefs")
	}
	os.WriteFile(f, []byte(`{"theme":"light","lang":"klingon","zoom":125}`), 0o644)
	if got := loadPrefs(f); got != (Prefs{"light", "system", 125}) {
		t.Fatalf("a bad field should fall back alone: %+v", got)
	}
	os.WriteFile(f, []byte(`not json`), 0o644)
	if got := loadPrefs(f); got != defaultPrefs() {
		t.Fatalf("broken file: %+v", got)
	}
	if _, err := os.Stat(f + ".new"); err == nil {
		t.Fatal("left its temporary file")
	}
}

func TestLanguageFollowsTheSystemUnlessPicked(t *testing.T) {
	cases := []struct {
		pick   string
		system []string
		want   string
	}{
		{"system", []string{"es-MX", "en-US"}, "es"},
		{"system", []string{"pt-PT"}, "pt-BR"},
		{"system", []string{"ja-JP", "de-CH"}, "de"},
		{"system", []string{"fr_CA.UTF-8"}, "fr"},
		{"system", []string{"ja-JP"}, "en"},
		{"system", nil, "en"},
		{"de", []string{"es-ES"}, "de"},
	}
	for _, c := range cases {
		if got := resolveLang(Prefs{"system", c.pick, 100}, c.system); got != c.want {
			t.Errorf("pick %s, system %v: %s, want %s", c.pick, c.system, got, c.want)
		}
	}
}

func TestLooksSetChecksAndSaves(t *testing.T) {
	l := &looks{file: filepath.Join(t.TempDir(), "sub", "prefs.json"), p: defaultPrefs(), system: []string{"en-US"}}
	if r := l.set("light", "es", 125, true); !r.Saved || r.Lang != "es" {
		t.Fatalf("set: %+v", r)
	}
	if got := loadPrefs(l.file); got != (Prefs{"light", "es", 125}) {
		t.Fatalf("not saved: %+v", got)
	}
	if r := l.set("light", "xx", 125, true); r.Saved || r.Lang != "es" {
		t.Fatalf("an invalid language was taken: %+v", r)
	}
	if r := l.set("dark", "system", 100, false); r.Saved || r.Lang != "en" || l.prefs().Theme != "dark" {
		t.Fatalf("not allowed to save: kept for now only: %+v %+v", r, l.prefs())
	}
}

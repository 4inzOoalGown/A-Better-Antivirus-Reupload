// Package i18n holds the languages ABA speaks besides English: which ones
// there are, which one a system's settings ask for, and the words of the
// app's data (the catalogs in this folder, used by package appapi and
// package whatsnew). The app's page has catalogs of its own
// (cmd/aba-app/frontend/js/i18n); docs/translations.md has the glossary
// both follow.
package i18n

import "strings"

// Languages are the ones ABA has words for, English first. A tag is what
// the page and the catalogs use ("pt-BR": Brazilian Portuguese, also for
// other kinds of Portuguese).
var Languages = []string{"en", "es", "pt-BR", "fr", "de"}

// Supported reports whether lang is one of Languages, exactly.
func Supported(lang string) bool {
	for _, l := range Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Match picks the language for a list of the system's preferred languages,
// most preferred first ("es-MX", "pt_PT.UTF-8", "de-CH", "en-US"): the first
// one ABA has, else English. Anything that isn't a language tag counts for
// nothing.
func Match(prefs []string) string {
	for _, p := range prefs {
		if l := match(p); l != "" {
			return l
		}
	}
	return "en"
}

func match(tag string) string {
	tag = strings.TrimSpace(tag)
	if i := strings.IndexAny(tag, ".@"); i >= 0 { // "de_DE.UTF-8", "fr_FR@euro"
		tag = tag[:i]
	}
	tag = strings.ToLower(strings.ReplaceAll(tag, "_", "-"))
	base, _, _ := strings.Cut(tag, "-")
	switch base {
	case "en":
		return "en"
	case "es":
		return "es"
	case "pt":
		return "pt-BR"
	case "fr":
		return "fr"
	case "de":
		return "de"
	}
	return ""
}

// Norm is lang if it's one ABA has, else English. For what came from
// outside (a request, a file): it's never used as anything but a key.
func Norm(lang string) string {
	if Supported(lang) {
		return lang
	}
	return "en"
}

// Command sitei18n writes the website in its other languages: site/es/,
// site/pt-br/, site/fr/ and site/de/, each an index.html made from the
// English site/index.html and that language's words (scripts/sitei18n/*.json).
//
//	go run ./scripts/sitei18n
//
// Run it after changing site/index.html or a language's words, and commit
// what it writes. The test (go test ./scripts/sitei18n) fails while a page
// is out of date, or while a language misses some of the English: the
// pages can't drift apart.
//
// A language file is a list of [English, translation] pairs. Each English
// is a piece of index.html exactly as it is written there (with its tags
// when that makes it unique); every piece must still be in the page. What
// else changes per language: <html lang>, the canonical address, og:url and
// og:locale, the language menu's current language, and links into the site
// (one folder down, so "media/x.webp" becomes "../media/x.webp").
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Lang is one of the site's other languages.
type Lang struct {
	Code   string // <html lang>, hreflang
	Dir    string // its folder in site/
	Locale string // og:locale
	Name   string // in the language menu
}

// Langs are the other languages, in the language menu's order.
var Langs = []Lang{
	{"es", "es", "es_ES", "ES"},
	{"pt-BR", "pt-br", "pt_BR", "PT"},
	{"fr", "fr", "fr_FR", "FR"},
	{"de", "de", "de_DE", "DE"},
}

const site = "https://abetterantivirus.com/"

// File is a language's words.
type File struct {
	// Pairs: [English, translation], as written in index.html.
	Pairs [][2]string `json:"pairs"`
}

// Build makes lang's page from the English page.
func Build(en []byte, l Lang, f File) ([]byte, error) {
	src := string(en)
	if len(f.Pairs) == 0 {
		return nil, fmt.Errorf("%s: no words", l.Code)
	}
	// 1. The words: every English piece, in one pass (longest first, so a
	// piece inside a longer one never wins, and a translation is never
	// translated again).
	tr := map[string]string{}
	var keys []string
	for _, p := range f.Pairs {
		if p[0] == "" || strings.TrimSpace(p[1]) == "" {
			return nil, fmt.Errorf("%s: an empty pair (%q)", l.Code, p[0])
		}
		if _, dup := tr[p[0]]; dup {
			return nil, fmt.Errorf("%s: %q is there twice", l.Code, p[0])
		}
		if !strings.Contains(src, p[0]) {
			return nil, fmt.Errorf("%s: %q isn't in index.html any more (the English changed: change the translation too)", l.Code, short(p[0]))
		}
		tr[p[0]] = p[1]
		keys = append(keys, p[0])
	}
	sort.SliceStable(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	quoted := make([]string, len(keys))
	for i, k := range keys {
		quoted[i] = regexp.QuoteMeta(k)
	}
	out := regexp.MustCompile(strings.Join(quoted, "|")).ReplaceAllStringFunc(src, func(m string) string { return tr[m] })

	// 2. The page's language and addresses.
	must := func(old, new string) error {
		if strings.Count(out, old) != 1 {
			return fmt.Errorf("%s: %q should be in index.html once", l.Code, short(old))
		}
		out = strings.Replace(out, old, new, 1)
		return nil
	}
	here := site + l.Dir + "/"
	for _, c := range [][2]string{
		{`<html lang="en">`, `<html lang="` + l.Code + `" data-root="../">`},
		{`<link rel="canonical" href="` + site + `">`, `<link rel="canonical" href="` + here + `">`},
		{`<meta property="og:url" content="` + site + `">`, `<meta property="og:url" content="` + here + `">`},
		{`<meta property="og:locale" content="en_US">`, `<meta property="og:locale" content="` + l.Locale + `">`},
		{`<meta property="og:locale:alternate" content="` + l.Locale + `">`, `<meta property="og:locale:alternate" content="en_US">`},
		{`<span>EN</span></summary>`, `<span>` + l.Name + `</span></summary>`},
		{` lang="en" aria-current="page">`, ` lang="en">`},
		{` hreflang="` + l.Code + `" lang="` + l.Code + `">`, ` hreflang="` + l.Code + `" lang="` + l.Code + `" aria-current="page">`},
	} {
		if err := must(c[0], c[1]); err != nil {
			return nil, err
		}
	}
	// 3. Links into the site, one folder down. (Absolute ones, #anchors and
	// the menu's "./" for English are left, or made "../".)
	attr := regexp.MustCompile(`\b(href|src|srcset|data-src-js|data-poster)="([^"]*)"`)
	out = attr.ReplaceAllStringFunc(out, func(m string) string {
		s := attr.FindStringSubmatch(m)
		name, v := s[1], s[2]
		if name == "srcset" {
			parts := strings.Split(v, ",")
			for i, p := range parts {
				lead := p[:len(p)-len(strings.TrimLeft(p, " "))]
				parts[i] = lead + down(strings.TrimLeft(p, " "))
			}
			return name + `="` + strings.Join(parts, ",") + `"`
		}
		return name + `="` + down(v) + `"`
	})
	out = strings.Replace(out, "<!doctype html>\n", "<!doctype html>\n<!-- Made by scripts/sitei18n from ../index.html and scripts/sitei18n/"+l.Dir+".json. Don't edit: change those and run it again. -->\n", 1)
	return []byte(out), nil
}

// down is a link into the site as seen from one folder down.
func down(v string) string {
	switch {
	case v == "./":
		return "../"
	case v == "" || strings.HasPrefix(v, "#") || strings.HasPrefix(v, "/") || strings.Contains(v, "://") || strings.HasPrefix(v, "mailto:") || strings.HasPrefix(v, "data:"):
		return v
	}
	return "../" + v
}

func short(s string) string {
	if len(s) > 70 {
		return s[:70] + "…"
	}
	return s
}

// Root is the repository's root, found from here.
func Root() (string, error) {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "site", "index.html")); err == nil {
			return dir, nil
		}
		up := filepath.Dir(dir)
		if up == dir {
			return "", fmt.Errorf("site/index.html not found above here")
		}
		dir = up
	}
}

// All builds every language's page: folder -> page.
func All(root string) (map[string][]byte, error) {
	en, err := os.ReadFile(filepath.Join(root, "site", "index.html"))
	if err != nil {
		return nil, err
	}
	pages := map[string][]byte{}
	for _, l := range Langs {
		b, err := os.ReadFile(filepath.Join(root, "scripts", "sitei18n", l.Dir+".json"))
		if err != nil {
			return nil, err
		}
		var f File
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s.json: %w", l.Dir, err)
		}
		page, err := Build(en, l, f)
		if err != nil {
			return nil, err
		}
		pages[l.Dir] = page
	}
	return pages, nil
}

func main() {
	root, err := Root()
	if err == nil {
		var pages map[string][]byte
		if pages, err = All(root); err == nil {
			for dir, page := range pages {
				p := filepath.Join(root, "site", dir, "index.html")
				if err = os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					break
				}
				if err = os.WriteFile(p, page, 0o644); err != nil {
					break
				}
				fmt.Println("wrote", filepath.Join("site", dir, "index.html"))
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sitei18n:", err)
		os.Exit(1)
	}
}

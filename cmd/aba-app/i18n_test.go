package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The page's message catalogs (frontend/js/i18n/<lang>.js): English is the
// source; every other language has exactly its keys, the same values to
// fill in, and a whole sentence for every plural and select. Every key the
// page asks for is there, and every key there is asked for.

var catalogLangs = []string{"en", "es", "pt-BR", "fr", "de"}

func loadCatalog(t *testing.T, lang string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("frontend", "js", "i18n", lang+".js"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, "export default ") || !strings.HasSuffix(s, ";") {
		t.Fatalf("%s.js: not `export default {…};`", lang)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(s, "export default "), ";")), &m); err != nil {
		t.Fatalf("%s.js: %v", lang, err)
	}
	return m
}

// msgArgs is what a message fills in: its {values} and, for each plural or
// select, the branches it has.
func msgArgs(msg string) (args []string, branches map[string][]string, err string) {
	branches = map[string][]string{}
	depth := 0
	re := regexp.MustCompile(`^\{\s*([\w-]+)\s*(?:,\s*(plural|select)\s*,)?`)
	for i := 0; i < len(msg); i++ {
		switch msg[i] {
		case '{':
			m := re.FindStringSubmatch(msg[i:])
			if m == nil {
				// a branch's own text: "{# baits}"
				depth++
				continue
			}
			if !slices.Contains(args, m[1]) {
				args = append(args, m[1])
			}
			depth++
			if m[2] != "" {
				// its branches: key {…} key {…} }
				j := i + len(m[0])
				var keys []string
				for j < len(msg) {
					for j < len(msg) && msg[j] == ' ' {
						j++
					}
					if j < len(msg) && msg[j] == '}' {
						break
					}
					k := j
					for j < len(msg) && msg[j] != '{' && msg[j] != ' ' {
						j++
					}
					keys = append(keys, msg[k:j])
					for j < len(msg) && msg[j] == ' ' {
						j++
					}
					if j >= len(msg) || msg[j] != '{' {
						return nil, nil, "branch without text"
					}
					d := 0
					for ; j < len(msg); j++ {
						if msg[j] == '{' {
							d++
						} else if msg[j] == '}' {
							d--
							if d == 0 {
								j++
								break
							}
						}
					}
				}
				sort.Strings(keys)
				branches[m[1]] = append(branches[m[1]], strings.Join(keys, " "))
				if !slices.Contains(keys, "other") {
					return nil, nil, m[1] + " has no `other` branch"
				}
			}
		case '}':
			depth--
			if depth < 0 {
				return nil, nil, "unbalanced }"
			}
		}
	}
	if depth != 0 {
		return nil, nil, "unbalanced {"
	}
	sort.Strings(args)
	return args, branches, ""
}

func TestCatalogsHaveEveryMessageInEveryLanguage(t *testing.T) {
	en := loadCatalog(t, "en")
	for k, v := range en {
		if strings.HasPrefix(k, "go:") {
			t.Errorf("en: %q: English needs no go: messages (the English is the key)", k)
		}
		if _, _, e := msgArgs(v); e != "" {
			t.Errorf("en: %s: %s", k, e)
		}
	}
	for _, lang := range catalogLangs[1:] {
		c := loadCatalog(t, lang)
		for k := range en {
			if _, ok := c[k]; !ok {
				t.Errorf("%s: missing %s", lang, k)
			}
		}
		for k, v := range c {
			if strings.HasPrefix(k, "go:") {
				continue // checked below
			}
			ev, ok := en[k]
			if !ok {
				t.Errorf("%s: %s is not an English message", lang, k)
				continue
			}
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: %s is empty", lang, k)
			}
			ea, _, _ := msgArgs(ev)
			la, _, e := msgArgs(v)
			if e != "" {
				t.Errorf("%s: %s: %s", lang, k, e)
				continue
			}
			// Every value English shows, the language shows; it fills in
			// nothing English doesn't have (but the machine's words, and a
			// choice English needed for its grammar may be left out).
			for _, a := range ea {
				if choice := strings.Contains(ev, "{"+a+", select"); !choice && !slices.Contains(la, a) {
					t.Errorf("%s: %s leaves out {%s}", lang, k, a)
				}
			}
			for _, a := range la {
				if !slices.Contains(ea, a) && a != "os" && a != "pc" && a != "thisPc" {
					t.Errorf("%s: %s fills in {%s}, which English doesn't have", lang, k, a)
				}
			}
		}
	}
}

// Every key the page uses is in English, and every English key is used:
// written out in the code (a call or a table of keys), in index.html, or
// under a prefix the code adds to (t('state.' + p.state)).
func TestCatalogKeysAreUsedAndThere(t *testing.T) {
	en := loadCatalog(t, "en")
	var src strings.Builder
	filepath.Walk("frontend", func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.Contains(p, "vendor") || strings.Contains(p, filepath.Join("js", "i18n")+string(filepath.Separator)) {
			return nil
		}
		if strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".html") {
			b, _ := os.ReadFile(p)
			src.Write(b)
			src.WriteByte('\n')
		}
		return nil
	})
	code := src.String()
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`['"\x60]([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9-]+)+)['"\x60]`).FindAllStringSubmatch(code, -1) {
		used[m[1]] = true
	}
	var prefixes []string
	for _, m := range regexp.MustCompile(`(?:\bt|\btx|\bhas)\('([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9-]+)*\.)' \+`).FindAllStringSubmatch(code, -1) {
		prefixes = append(prefixes, m[1])
	}
	for _, m := range regexp.MustCompile(`'([a-z][A-Za-z0-9]*\.(?:[A-Za-z0-9-]+\.)*)' \+ `).FindAllStringSubmatch(code, -1) {
		prefixes = append(prefixes, m[1])
	}
	for k := range en {
		if used[k] {
			continue
		}
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			continue
		}
		t.Errorf("en: %s is never used", k)
	}
	// every literal t('…') / tx('…') is a message
	for _, m := range regexp.MustCompile(`\bt[x]?\('([^']+)'[,)]`).FindAllStringSubmatch(code, -1) {
		if _, ok := en[m[1]]; !ok {
			t.Errorf("the page asks for %q: not in en.js", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`data-i18n(?:-aria)?="([^"]+)"`).FindAllStringSubmatch(code, -1) {
		if _, ok := en[m[1]]; !ok {
			t.Errorf("index.html asks for %q: not in en.js", m[1])
		}
	}
}

// A "go:" message translates words ABA's Go code writes (a bait's name, a
// health check's, a sentence of the service's): its English must still be
// in the Go code, or the translation is never seen.
func TestGoWordsStillExist(t *testing.T) {
	var gosrc strings.Builder
	for _, dir := range []string{"../../internal", "."} {
		filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				b, _ := os.ReadFile(p)
				gosrc.Write(b)
			}
			return nil
		})
	}
	// (words that name the machine are put together with platform.PC: "Keep this " + platform.PC + " offline.")
	g := strings.NewReplacer(`" + platform.PC + "`, "PC", `" + platform.PC`, "PC\"", `platform.PC + "`, `"PC`).Replace(gosrc.String())
	for _, lang := range catalogLangs[1:] {
		for k := range loadCatalog(t, lang) {
			en, ok := strings.CutPrefix(k, "go:")
			if !ok {
				continue
			}
			lit, _ := json.Marshal(en) // as a Go string literal would say it
			if !strings.Contains(g, en) && !strings.Contains(g, strings.Trim(string(lit), `"`)) {
				t.Errorf("%s: %q isn't in the Go code any more", lang, en)
			}
		}
	}
}

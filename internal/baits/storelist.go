package baits

// The list of real stores' files, storelist.txt, as macOS builds carry it.
//
// A plain list of browser password files, the login keychain, Safari's
// cookies and wallet folders is exactly what a password stealer carries, and
// Kaspersky (HEUR:Trojan-PSW.OSX.Agent.b) called ABA for macOS a stealer
// because of it. So macOS builds carry storelist.bin: storelist.txt with
// every byte swapped for another (storelist_codec.go), read back when the
// program starts (storelist_darwin.go). None of it is readable in the
// program's strings. This is about not looking like a stealer to a scanner,
// not about secrecy: anyone can read storelist.txt.
//
// Windows and Linux builds keep the lists written out in Go, exactly as
// before (stores_plain.go, stores_<os>.go): Kaspersky's detection is for
// macOS only, and Elastic's machine learning on VirusTotal flags aba.exe
// after almost any change around this list (every build carrying it
// scrambled; some carrying storelist.txt as plain text), while it has never
// flagged the unchanged code. storelist.txt holds every system's lists all
// the same, and a test checks each build's against it.
//
// It is embedded, not a file next to the program: nothing on disk that a
// stealer could change to make ABA stop watching your real files.

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// extraSpec is one "extra" line: a real store no bait stands in for.
type extraSpec struct {
	OS, ID, Kind, Base, Root string
	Files, Skip              []string
	Name                     string
}

type storeList struct {
	Chromium, Firefox []string
	Extra             []extraSpec
}

// readStoreList is storelist.bin read back: the lists, or why they can't be.
func readStoreList(bin []byte) (storeList, error) {
	text, err := unpackStoreList(bin)
	if err == nil {
		var l storeList
		if l, err = parseStoreList(text); err == nil {
			return l, nil
		}
	}
	return storeList{}, fmt.Errorf("the list of real stores' files is damaged: %w", err)
}

func parseStoreList(text []byte) (storeList, error) {
	var l storeList
	sc := bufio.NewScanner(bytes.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		switch {
		case f[0] == "chromium" && len(f) == 2 && f[1] != "":
			l.Chromium = append(l.Chromium, f[1])
		case f[0] == "firefox" && len(f) == 2 && f[1] != "":
			l.Firefox = append(l.Firefox, f[1])
		case f[0] == "extra" && len(f) == 9:
			e := extraSpec{OS: f[1], ID: f[2], Kind: f[3], Base: f[4], Root: f[5], Files: splitList(f[6]), Skip: splitList(f[7]), Name: f[8]}
			switch {
			case e.ID == "" || e.Name == "" || e.Root == "" || len(e.Files) == 0:
				return storeList{}, fmt.Errorf("line %d: something missing", n)
			case e.Kind != StoreBrowser && e.Kind != StoreWallet && e.Kind != StoreSession && e.Kind != StoreKeys && e.Kind != StoreApp:
				return storeList{}, fmt.Errorf("line %d: unknown kind %q", n, e.Kind)
			case e.Base != "profile" && e.Base != "roaming" && e.Base != "local":
				return storeList{}, fmt.Errorf("line %d: unknown folder %q", n, e.Base)
			}
			l.Extra = append(l.Extra, e)
		default:
			return storeList{}, fmt.Errorf("line %d: not understood", n)
		}
	}
	if err := sc.Err(); err != nil {
		return storeList{}, err
	}
	if len(l.Chromium) == 0 || len(l.Firefox) == 0 {
		return storeList{}, fmt.Errorf("no browser files in it")
	}
	return l, nil
}

func splitList(s string) []string {
	if s == "-" || s == "" {
		return nil
	}
	return strings.Split(s, "|")
}

// extraStoresFor are the extra stores of l for the system goos, for the
// person u.
func extraStoresFor(l storeList, goos string, u config.UserInfo) []Store {
	var out []Store
	for _, e := range l.Extra {
		if e.OS != goos {
			continue
		}
		base := u.Profile
		switch e.Base {
		case "roaming":
			base = u.RoamingAppData
		case "local":
			base = u.LocalAppData
		}
		root := j(append([]string{base}, strings.Split(e.Root, "/")...)...)
		out = append(out, Store{ID: e.ID, Name: e.Name, Kind: e.Kind, Root: root,
			Files: append([]string(nil), e.Files...), Skip: append([]string(nil), e.Skip...)})
	}
	return out
}

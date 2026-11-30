package baits

// The list of real stores' files (storelist.txt), as the program carries it.
//
// A plain list of browser password files, the login keychain, Safari's
// cookies and wallet folders is exactly what a password stealer carries, and
// Kaspersky (HEUR:Trojan-PSW.OSX.Agent.b) called ABA for macOS a stealer
// because of it. So on macOS the list is compiled in scrambled, every byte
// swapped for another (storelist.bin, storelist_darwin.go): none of it is
// readable in the program's strings. This is about not looking like a
// stealer to a scanner, not about secrecy: anyone can read storelist.txt.
//
// On Windows and Linux the same storelist.txt is compiled in as it is
// (storelist_other.go): no scanner minded the list there, and one (Elastic's
// machine learning, on Windows) marked the scrambled copy and the code that
// reads it back as malware. Same list, same reading of it, on every system.
//
// It is embedded, not a file next to the program: nothing on disk that a
// stealer could change to make ABA stop watching your real files.

import (
	"bufio"
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"sync"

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

var (
	storeListOnce sync.Once
	storeListVal  storeList
	storeListErr  error
)

// loadedStoreList is the list, read back once. If it can't be read (it's
// compiled in, so only a broken build would do that), the stores are still
// worked out from the baits' own files: just without a browser's other
// secrets and without the extra stores. StoreListErr says so.
func loadedStoreList() storeList {
	storeListOnce.Do(func() {
		var text []byte
		if text, storeListErr = storeListText(); storeListErr == nil {
			storeListVal, storeListErr = parseStoreList(text)
		}
		if storeListErr != nil {
			storeListVal, storeListErr = storeList{}, fmt.Errorf("the list of real stores' files is damaged: %w", storeListErr)
		}
	})
	return storeListVal
}

// StoreListErr is why the list of real stores' files couldn't be read, or
// nil. The flight recorder then watches less than it should; the service
// logs this and doctor reports it.
func StoreListErr() error {
	loadedStoreList()
	return storeListErr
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

// chromiumSecrets are the files of a Chromium-family browser (Chrome, Edge,
// Brave…) that hold what stealers take, in every profile: the key that
// unlocks the passwords and cookies, the passwords, cookies, saved cards and
// MetaMask's vault.
func chromiumSecrets() []string { return loadedStoreList().Chromium }

// firefoxSecrets are the same for Firefox, in every profile folder.
func firefoxSecrets() []string { return loadedStoreList().Firefox }

// extraStores are real stores no bait stands in for: the keys in your own
// .ssh folder, and the system's own password stores (Windows' Credential
// Manager, the Mac's login keychain and Safari's cookies, GNOME Keyring and
// KWallet), and cloud keys.
func extraStores(u config.UserInfo) []Store {
	return extraStoresFor(loadedStoreList(), runtime.GOOS, u)
}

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

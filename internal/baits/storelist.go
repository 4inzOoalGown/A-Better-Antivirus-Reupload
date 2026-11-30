package baits

// The list of real stores' files (storelist.txt), as the program carries it.
//
// A plain list of browser password files, the login keychain, Safari's
// cookies and wallet folders is exactly what a password stealer carries, and
// at least one antivirus (Kaspersky's HEUR:Trojan-PSW.OSX.Agent.b) called ABA
// a stealer because of it. So the list is compiled in packed (deflate) and
// scrambled: none of it is readable in the program's strings. This is about
// not looking like a stealer to a scanner, not about secrecy: anyone can
// read storelist.txt, and unpacking is a few lines.
//
// It is embedded, not a file next to the program: nothing on disk that a
// stealer could change to make ABA stop watching your real files.

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

//go:embed storelist.bin
var storeListBin []byte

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

// loadedStoreList is the list, unpacked once. If it can't be read (it's
// compiled in, so only a broken build would do that), the stores are still
// worked out from the baits' own files: just without a browser's other
// secrets and without the extra stores. StoreListErr says so.
func loadedStoreList() storeList {
	storeListOnce.Do(func() {
		storeListVal, storeListErr = decodeStoreList(storeListBin)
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

// scramble XORs b with a fixed stream (both ways: it undoes itself).
func scramble(b []byte) []byte {
	out := make([]byte, len(b))
	x := uint32(0x5ab1e5ed)
	for i, c := range b {
		x = x*1664525 + 1013904223
		out[i] = c ^ byte(x>>24)
	}
	return out
}

// encodeStoreList packs storelist.txt into what storelist.bin holds: the
// text's SHA-256, then the text deflated, all scrambled.
func encodeStoreList(text []byte) ([]byte, error) {
	sum := sha256.Sum256(text)
	buf := bytes.NewBuffer(sum[:])
	w, err := flate.NewWriter(buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(text); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return scramble(buf.Bytes()), nil
}

// unpackStoreList is storelist.bin back to the text of storelist.txt.
func unpackStoreList(bin []byte) ([]byte, error) {
	b := scramble(bin)
	if len(b) < sha256.Size {
		return nil, errors.New("too short")
	}
	text, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b[sha256.Size:])), 1<<20))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(text); !bytes.Equal(sum[:], b[:sha256.Size]) {
		return nil, errors.New("checksum mismatch")
	}
	return text, nil
}

func decodeStoreList(bin []byte) (storeList, error) {
	text, err := unpackStoreList(bin)
	if err != nil {
		return storeList{}, fmt.Errorf("the list of real stores' files is damaged: %w", err)
	}
	l, err := parseStoreList(text)
	if err != nil {
		return storeList{}, fmt.Errorf("the list of real stores' files is damaged: %w", err)
	}
	return l, nil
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

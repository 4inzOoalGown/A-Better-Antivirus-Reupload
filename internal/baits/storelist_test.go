package baits

import (
	"bytes"
	"flag"
	"go/build"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var updateStoreList = flag.Bool("update-storelist", false, "rewrite storelist.bin from storelist.txt")

// storeListBinFile is storelist.bin as it is in the source tree (only macOS
// builds embed it; its test runs everywhere).
func storeListBinFile(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("storelist.bin")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestStoreListBinIsTheText: storelist.bin is storelist.txt, scrambled, and
// what this build reads back is exactly storelist.txt. -update-storelist
// rewrites storelist.bin after an edit to the text.
func TestStoreListBinIsTheText(t *testing.T) {
	text, err := os.ReadFile("storelist.txt")
	if err != nil {
		t.Fatal(err)
	}
	if *updateStoreList {
		bin, err := encodeStoreList(text)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("storelist.bin", bin, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := unpackStoreList(storeListBinFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, text) {
		t.Fatal("storelist.bin isn't storelist.txt: run go test ./internal/baits -run TestStoreList -update-storelist")
	}
}

// TestCompiledInStoreListIsTheText: what this build watches (read from
// storelist.bin on macOS, written out in Go on Windows and Linux) is what
// storelist.txt says for this system.
func TestCompiledInStoreListIsTheText(t *testing.T) {
	text, err := os.ReadFile("storelist.txt")
	if err != nil {
		t.Fatal(err)
	}
	l, err := parseStoreList(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(chromiumSecrets, l.Chromium) {
		t.Errorf("chromiumSecrets = %q, storelist.txt has %q", chromiumSecrets, l.Chromium)
	}
	if !reflect.DeepEqual(firefoxSecrets, l.Firefox) {
		t.Errorf("firefoxSecrets = %q, storelist.txt has %q", firefoxSecrets, l.Firefox)
	}
	u := storeUser(t)
	if got, want := extraStores(u), extraStoresFor(l, runtime.GOOS, u); !reflect.DeepEqual(got, want) || len(want) == 0 {
		t.Errorf("extraStores:\n got %#v\nstorelist.txt %#v", got, want)
	}
}

// TestStoreListIsUnchanged pins storelist.bin to what ABA watched before
// macOS builds read it from there (stores.go, stores_<os>.go up to v0.11):
// every OS's, whatever OS the test runs on.
func TestStoreListIsUnchanged(t *testing.T) {
	l, err := readStoreList(storeListBinFile(t))
	if err != nil {
		t.Fatal(err)
	}
	wantChromium := []string{
		"Local State",
		"*/Login Data", "*/Login Data For Account", "*/Ya Passman Data",
		"*/Cookies", "*/Network/Cookies",
		"*/Web Data",
		"*/Local Extension Settings/" + metamaskID + "/*",
	}
	if !reflect.DeepEqual(l.Chromium, wantChromium) {
		t.Errorf("chromium = %q, want %q", l.Chromium, wantChromium)
	}
	if want := []string{"*/logins.json", "*/key4.db", "*/cookies.sqlite"}; !reflect.DeepEqual(l.Firefox, want) {
		t.Errorf("firefox = %q, want %q", l.Firefox, want)
	}

	u := config.UserInfo{Profile: filepath.FromSlash("/h"), RoamingAppData: filepath.FromSlash("/h/roam"), LocalAppData: filepath.FromSlash("/h/local")}
	want := map[string][]Store{
		"windows": {
			{ID: "ssh", Name: "your SSH keys", Kind: StoreKeys, Root: j(u.Profile, ".ssh"), Files: []string{"id_*", "*.pem"}, Skip: []string{"*.pub"}},
			{ID: "credman", Name: "your Windows Credential Manager", Kind: StoreKeys, Root: j(u.RoamingAppData, "Microsoft", "Credentials"), Files: []string{"*"}},
			{ID: "credman-local", Name: "your Windows Credential Manager", Kind: StoreKeys, Root: j(u.LocalAppData, "Microsoft", "Credentials"), Files: []string{"*"}},
		},
		"darwin": {
			{ID: "ssh", Name: "your SSH keys", Kind: StoreKeys, Root: j(u.Profile, ".ssh"), Files: []string{"id_*", "*.pem"}, Skip: []string{"*.pub"}},
			{ID: "aws-keys", Name: "your AWS keys", Kind: StoreKeys, Root: j(u.Profile, ".aws"), Files: []string{"credentials"}},
			{ID: "keychain", Name: "your login keychain", Kind: StoreKeys, Root: j(u.Profile, "Library", "Keychains"), Files: []string{"login.keychain-db", "login.keychain"}},
			{ID: "safari", Name: "your Safari", Kind: StoreBrowser, Root: j(u.Profile, "Library"),
				Files: []string{"Cookies/Cookies.binarycookies", "Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"}},
		},
		"linux": {
			{ID: "ssh", Name: "your SSH keys", Kind: StoreKeys, Root: j(u.Profile, ".ssh"), Files: []string{"id_*", "*.pem"}, Skip: []string{"*.pub"}},
			{ID: "aws-keys", Name: "your AWS keys", Kind: StoreKeys, Root: j(u.Profile, ".aws"), Files: []string{"credentials"}},
			{ID: "keyring", Name: "your desktop's password store (GNOME Keyring or KWallet)", Kind: StoreKeys, Root: j(u.Profile, ".local", "share"),
				Files: []string{"keyrings/*.keyring", "kwalletd/*.kwl"}},
		},
	}
	for goos, w := range want {
		if got := extraStoresFor(l, goos, u); !reflect.DeepEqual(got, w) {
			t.Errorf("%s extra stores:\n got %#v\nwant %#v", goos, got, w)
		}
	}
	if n := len(l.Extra); n != 10 {
		t.Errorf("%d extra stores, want 10", n)
	}
}

// TestStoreListIsNotPlainText: the point of scrambling it. None of the
// list's file names may be readable in storelist.bin, nor written out in the
// Go code that's compiled in.
func TestStoreListIsNotPlainText(t *testing.T) {
	storeListBin := storeListBinFile(t)
	for _, s := range []string{"Login Data", "logins.json", "key4.db", "keychain", "binarycookies", "Passman", "kwalletd", "Credentials", "Local State"} {
		if bytes.Contains(bytes.ToLower(storeListBin), bytes.ToLower([]byte(s))) {
			t.Errorf("storelist.bin has %q in plain text", s)
		}
	}
	// Names only the store list has (the catalog has "Login Data" and the
	// like for its baits), in the string literals of the code macOS builds
	// compile (Windows and Linux keep theirs written out, storelist.go).
	only := []string{"Login Data For Account", "Network/Cookies", "login.keychain", "binarycookies", "kwalletd", ".kwl"}
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	mac := build.Default
	mac.GOOS, mac.GOARCH = "darwin", "arm64"
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if ok, err := mac.MatchFile(".", f); err != nil || !ok {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var sc scanner.Scanner
		sc.Init(fset.AddFile(f, -1, len(src)), src, nil, 0)
		for {
			pos, tok, lit := sc.Scan()
			if tok == token.EOF {
				break
			}
			if tok != token.STRING {
				continue
			}
			for _, s := range only {
				if strings.Contains(lit, s) {
					t.Errorf("%s: %s has %q in a string: put it in storelist.txt", fset.Position(pos), lit, s)
				}
			}
		}
	}
}

// TestDamagedStoreListIsNoticed: a damaged storelist.bin isn't read as a
// list (storelist_darwin_test.go: and ABA still runs).
func TestDamagedStoreListIsNoticed(t *testing.T) {
	bad := storeListBinFile(t)
	bad[len(bad)/2] ^= 0xff
	if _, err := readStoreList(bad); err == nil {
		t.Error("a damaged list was read")
	}
	if _, err := readStoreList(nil); err == nil {
		t.Error("an empty list was read")
	}
	if _, err := parseStoreList([]byte("extra\tdarwin\tx\tkeys\tnowhere\ta\tb\t-\tname\nchromium\ta\nfirefox\tb\n")); err == nil {
		t.Error("an unknown folder parsed")
	}
}

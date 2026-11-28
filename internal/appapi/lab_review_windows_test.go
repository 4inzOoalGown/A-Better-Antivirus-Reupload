package appapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// TestReviewLab proves the PR #57 review fixes on a lab PC with ABA
// installed, the way the app's bridge drives it (Actor with the installed
// CLI), as an administrator: ABA_REVIEW_LAB=1. Never on a real PC: it plants
// and removes baits and ends by uninstalling ABA.
//
// Beforehand, a program running as the person with their ordinary rights
// (medium integrity) planted what malware would (ABA_REVIEW_PLANTED lists
// the paths it made): junctions in Documents to System32 and to ABA's data
// folder, and an administrator made Documents\admin-only.txt (owned by
// Administrators, readable only by them) holding "ADMIN-ONLY-SECRET".
func TestReviewLab(t *testing.T) {
	if os.Getenv("ABA_REVIEW_LAB") != "1" {
		t.Skip("lab only (ABA_REVIEW_LAB=1)")
	}
	out := os.Getenv("ABA_REVIEW_OUT")
	if out == "" {
		out = t.TempDir()
	}
	os.MkdirAll(out, 0o755)
	a := &Actor{CLI: paths.InstalledCLI(), Exists: DiskExists, Run: RunCLI, Secrets: config.LoadSecrets}
	var log []map[string]any
	save := func(name string, v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		os.WriteFile(filepath.Join(out, name+".json"), b, 0o644)
	}
	defer func() { save("log", log) }()
	act := func(kind, id, arg string, wantOK bool) (Result, string) {
		t.Helper()
		r := a.Act(kind, id, arg)
		page, _ := json.Marshal(r) // exactly what the page would get (Private is never in it)
		entry := map[string]any{"kind": kind, "id": id, "arg": arg, "ok": r.OK, "page": json.RawMessage(page)}
		if r.Private != nil {
			entry["privateTitle"] = r.Private.Title
		}
		log = append(log, entry)
		if r.OK != wantOK {
			t.Errorf("%s %q %q: ok=%v, want %v: %s", kind, id, arg, r.OK, wantOK, r.Message)
		}
		return r, string(page)
	}
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	prof := sysenv.ProfileDir(cfg.User.SID)
	docs := filepath.Join(prof, "Documents")
	sys := sysenv.Machine().Defaults()
	data := paths.DataDir()
	listing := func(dir string) []string {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		return names
	}
	beforeData, beforeSys := listing(data), len(listing(filepath.Join(sys.SystemRoot, "System32")))

	// ---- finding 1: refused, nothing made or read ----
	attacks := []string{
		`C:\PROGRA~1\aba-review.dll`,                                // Program Files by its short name
		`C:\PROGRA~3\FILEAC~1\aba-review.json`,                      // ProgramData\FileAccessMonitor by short names
		filepath.Join(docs, `j-sys\aba-review.dll`),                 // junction -> System32
		filepath.Join(docs, `j-sys\drivers\x\a.dll`),                // folders made below it
		filepath.Join(docs, `j-fam\aba-review.json`),                // junction -> ABA's data folder
		filepath.Join(docs, `j-fam\secrets.json`),                   // adopt an admin-only file through it
		filepath.Join(docs, `j-fam\config.json`),                    //
		`C:\PROGRA~3\FILEAC~1\secrets.json`,                         // ... or by short names
		filepath.Join(docs, "admin-only.txt"),                       // an admin-only file in your own folder
		`C:\Users\Default\Documents\aba-review.txt`,                 // another profile
		`C:\Users\Public\Documents\aba-review.txt`,                  //
		filepath.Join(docs, "NUL"), filepath.Join(docs, "com1.txt"), // devices
		docs + `\x.txt:stream`, `\\?\` + docs + `\x.txt`, `\\localhost\C$\Windows\aba-review.dll`,
	}
	// A hard link to an admin-only file, if the planter could make one (on
	// Windows 11 it can't: "Access is denied"; then there's nothing there and
	// the path would just be a new bait of yours).
	if _, err := os.Lstat(filepath.Join(docs, "hl-secret.txt")); err == nil {
		attacks = append(attacks, filepath.Join(docs, "hl-secret.txt"))
	}
	for _, p := range attacks {
		r, page := act(ActBaitAddFile, "", p, false)
		for _, secret := range []string{"ADMIN-ONLY-SECRET", `"phone"`, `"canary"`, "hunter2"} {
			if strings.Contains(page, secret) {
				t.Errorf("%s: the page got %s: %s", p, secret, page)
			}
		}
		_ = r
	}
	if got := listing(data); strings.Join(got, "|") != strings.Join(beforeData, "|") {
		t.Errorf("ABA's data folder changed: %v -> %v", beforeData, got)
	}
	if n := len(listing(filepath.Join(sys.SystemRoot, "System32"))); n != beforeSys {
		t.Errorf("System32 has %d entries, had %d", n, beforeSys)
	}
	for _, p := range []string{filepath.Join(sys.ProgramFiles, "aba-review.dll"), filepath.Join(sys.SystemRoot, "System32", "aba-review.dll"),
		filepath.Join(sys.SystemRoot, "System32", "drivers", "x"), filepath.Join(data, "aba-review.json")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was made", p)
		}
	}
	st, _ := config.LoadState()
	stb, _ := json.Marshal(st)
	if strings.Contains(string(stb), "ADMIN-ONLY-SECRET") || strings.Contains(strings.ToLower(string(stb)), "aba-review") {
		t.Error("state.json took one of them in")
	}
	s0, _ := Load("lab")
	save("baits-after-attacks", s0.Baits())

	// ---- normal custom baits still work ----
	notes, err := os.Lstat(filepath.Join(docs, "my notes.txt")) // (never opened: it's about to be a bait)
	if err != nil {
		t.Fatal(err)
	}
	good := []string{filepath.Join(docs, `Taxes 2026\bank logins.txt`), filepath.Join(prof, `Desktop\review passwords.txt`), filepath.Join(docs, "my notes.txt")}
	ids := []string{}
	for _, p := range good {
		r, _ := act(ActBaitAddFile, "", p, true)
		var d struct{ ID, Path string }
		raw, _ := r.Details.(json.RawMessage)
		json.Unmarshal(raw, &d)
		ids = append(ids, d.ID)
		if !strings.EqualFold(d.Path, p) {
			t.Errorf("planted %s as %s", p, d.Path)
		}
	}
	r, page := act(ActBaitShow, ids[2], "", true)
	if !strings.Contains(page, "my own notes") {
		t.Errorf("bait-show of your own adopted file: %s", page)
	}
	_ = r
	s1, _ := Load("lab")
	save("baits-good", s1.Baits())
	for _, id := range ids {
		act(ActBaitRemove, id, "", true)
	}
	if _, err := os.Stat(filepath.Join(docs, "Taxes 2026")); !os.IsNotExist(err) {
		t.Errorf("the folder ABA made is still there: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(docs, "my notes.txt")); err != nil || fi.Size() != notes.Size() || !fi.ModTime().Equal(notes.ModTime()) {
		t.Errorf("your own file after removing its bait: %v", err)
	}

	// ---- finding 3: a failed phone test shows no secret ----
	const topic, hook = "aba-review-topic-9x7q2k", "REVIEWtokenREVIEWtokenREVIEWtokenREVIEWtoken_-0123456789abcdefghij"
	_, page = act(ActPhoneSet, "", `{"kind":"ntfy","ntfy":{"server":"http://127.0.0.1:9","topic":"`+topic+`","token":"tk_reviewlabtoken"},"minTier":"warn"}`, true)
	if !strings.Contains(page, "testError") || strings.Contains(page, topic) || strings.Contains(page, "tk_reviewlabtoken") {
		t.Errorf("ntfy phone-set: %s", page)
	}
	_, page = act(ActPhoneTest, "", "", false)
	if strings.Contains(page, topic) {
		t.Errorf("ntfy phone-test: %s", page)
	}
	_, page = act(ActPhoneSet, "", `{"kind":"discord","discord":{"webhookUrl":"https://discord.com/api/webhooks/123456789012345678/`+hook+`"}}`, true)
	if !strings.Contains(page, "testError") || strings.Contains(page, hook) || strings.Contains(page, "123456789012345678") {
		t.Errorf("discord phone-set: %s", page)
	}
	_, page = act(ActPhoneTest, "", "", false)
	if strings.Contains(page, hook) {
		t.Errorf("discord phone-test: %s", page)
	}
	st1, _ := Load("lab")
	sb, _ := json.Marshal(st1.Settings())
	if strings.Contains(string(sb), topic) || strings.Contains(string(sb), hook) {
		t.Error("the settings model shows a secret")
	}
	act(ActPhoneOff, "", "", true)

	// ---- finding 2: uninstall shows the canary links in the app's window only ----
	const link = "https://canarytokens.org/manage?token=LABFAKEtoken123&auth=LABFAKEauth456"
	sec, err := config.LoadSecrets()
	if err != nil {
		t.Fatal(err)
	}
	sec.Canary = config.CanaryConfig{Email: "lab@example.invalid", Tokens: []config.CanaryToken{{Kind: "web", Token: "LABFAKEtoken123", AuthToken: "LABFAKEauth456", ManageURL: link}}}
	if err := config.SaveSecrets(sec); err != nil {
		t.Fatal(err)
	}
	r, page = act(ActUninstall, "", "purge", true)
	if strings.Contains(page, "LABFAKE") || strings.Contains(page, "canarytokens.org/manage") {
		t.Errorf("the page got a canary link: %s", page)
	}
	if r.Private == nil || !strings.Contains(r.Private.Text, link) {
		t.Errorf("the links aren't in the private window: %+v", r.Private)
	} else {
		os.WriteFile(filepath.Join(out, "uninstall-private.txt"), []byte(r.Private.Title+"\n\n"+r.Private.Text), 0o644)
	}
	for _, ev := range a.Progress().Events {
		if strings.Contains(ev.Text, "LABFAKE") {
			t.Errorf("progress event with a canary link: %s", ev.Text)
		}
	}
}

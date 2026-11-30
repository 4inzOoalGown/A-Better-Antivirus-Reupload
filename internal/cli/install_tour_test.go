package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
)

// What Setup's command-line options decide isn't asked again in the app's
// welcome tour; what they leave open is.
func TestTourLeft(t *testing.T) {
	all := support{true, true, true}
	for _, c := range []struct {
		name string
		f    installFlags
		has  support
		want []string
	}{
		{"nothing given (Setup clicked through)", installFlags{}, all, tour.Items},
		{"phone given", installFlags{ntfyTopic: "aba-x"}, all, []string{tour.Clipboard, tour.Miners, tour.NetShield, tour.Updates}},
		{"one trap given", installFlags{setMiners: true}, all, []string{tour.Phone, tour.Clipboard, tour.NetShield, tour.Updates}},
		{"traps off is a decision too", installFlags{setClippers: true, setMiners: true, clippers: false}, all, []string{tour.Phone, tour.NetShield, tour.Updates}},
		// Ransomware undo is never asked: turned on in Settings › Undo (or --undo).
		{"undo is never left to ask", installFlags{}, all, []string{tour.Phone, tour.Clipboard, tour.Miners, tour.NetShield, tour.Updates}},
		{"undo given changes nothing to ask", installFlags{setUndo: true, undo: true}, all, []string{tour.Phone, tour.Clipboard, tour.Miners, tour.NetShield, tour.Updates}},
		{"netshield off is a decision", installFlags{netshield: "off"}, all, []string{tour.Phone, tour.Clipboard, tour.Miners, tour.Updates}},
		{"updates given", installFlags{setUpdate: true}, all, []string{tour.Phone, tour.Clipboard, tour.Miners, tour.NetShield}},
		{"everything given", installFlags{ntfyTopic: "aba-x", setClippers: true, setMiners: true, setUndo: true, netshield: "default", setUpdate: true}, all, nil},
		{"what this system lacks isn't asked", installFlags{}, support{}, []string{tour.Phone, tour.Updates}},
	} {
		if got := tourLeft(c.f, c.has); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Command lines like the ones Setup builds (TestSetupFlagsExist keeps its
// flags real) parse into what tourLeft reads: a flag counts as decided only
// when it was given.
func TestInstallFlagsDecide(t *testing.T) {
	all := support{true, true, true}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"--yes", "--keep-settings", "--preset", "balanced", "--learning", "0"}, tour.Items},
		{[]string{"--yes", "--keep-settings", "--preset", "balanced", "--learning", "0", "--auto-update=false", "--ntfy-topic", "aba-ci", "--miners=true"},
			[]string{tour.Clipboard, tour.NetShield}},
		{[]string{"--yes", "--clippers=false", "--miners=false", "--undo=false", "--netshield=off", "--auto-update=true", "--ntfy-topic", "x"}, nil},
	} {
		var got installFlags
		ran := false
		cmd := newInstallCmd(func(f installFlags) error { got, ran = f, true; return nil })
		cmd.SetArgs(c.args)
		if err := cmd.Execute(); err != nil || !ran {
			t.Fatalf("%v: %v (ran: %v)", c.args, err, ran)
		}
		if l := tourLeft(got, all); !slices.Equal(l, c.want) {
			t.Errorf("%v: left %v, want %v", c.args, l, c.want)
		}
	}
}

// Every flag ABA-Setup.exe passes to `aba install` (installer/aba.iss,
// AbaArguments: literal " --flag" and OnOffArgument('flag', ...)) is one
// `aba install` has: a renamed flag would fail every Setup.
func TestSetupFlagsExist(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "aba.iss"))
	if err != nil {
		t.Skip(err)
	}
	src := string(b)
	i := regexp.MustCompile(`(?m)^function AbaArguments`).FindStringIndex(src)
	if i == nil {
		t.Fatal("aba.iss has no AbaArguments")
	}
	body := src[i[0]:]
	body = body[:regexp.MustCompile(`(?m)^end;`).FindStringIndex(body)[1]]
	var flags []string
	for _, m := range regexp.MustCompile(` --([a-z-]+)|OnOffArgument\('([a-z-]+)'`).FindAllStringSubmatch(body, -1) {
		flags = append(flags, m[1]+m[2])
	}
	for _, want := range []string{"yes", "keep-settings", "preset", "learning", "auto-update", "ntfy-topic", "clippers", "miners", "netshield", "canary-email", "baits", "user"} {
		if !slices.Contains(flags, want) {
			t.Errorf("AbaArguments doesn't pass --%s any more (found %v): update this test", want, flags)
		}
	}
	cmd := newInstallCmd(func(installFlags) error { return nil })
	for _, f := range flags {
		if cmd.Flags().Lookup(f) == nil {
			t.Errorf("Setup passes --%s, which aba install doesn't have", f)
		}
	}
}

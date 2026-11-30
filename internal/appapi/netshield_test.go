package appapi

import (
	"slices"
	"testing"
)

func TestNetShieldActs(t *testing.T) {
	ok := []struct {
		kind, id, arg string
		want          []string
	}{
		{ActNetShield, "", "on", []string{"netshield", "on", "--json", "--yes"}},
		{ActNetShield, "", "off", []string{"netshield", "off", "--json", "--yes"}},
		{ActNetShieldList, "adult", "on", []string{"netshield", "lists", "--json", "--yes", "--", "adult", "on"}},
		{ActNetShieldAllow, "", "https://www.Example.com/x?y", []string{"netshield", "allow", "--json", "--yes", "--", "www.example.com"}},
		{ActNetShieldUnallow, "", "example.com", []string{"netshield", "unallow", "--json", "--yes", "--", "example.com"}},
		{ActNetShieldPause, "", "60", []string{"netshield", "pause", "60", "--json", "--yes"}},
		{ActNetShieldPause, "", "off", []string{"netshield", "pause", "off", "--json", "--yes"}},
		{ActNetShieldUpdate, "", "", []string{"netshield", "update", "--json", "--yes"}},
		{ActNetShieldForget, "", "", []string{"netshield", "forget", "--json", "--yes"}},
	}
	for _, c := range ok {
		got, err := Command(c.kind, c.id, c.arg, Exists{})
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s %q %q: %q %v", c.kind, c.id, c.arg, got, err)
		}
	}
	bad := []struct{ kind, id, arg string }{
		{ActNetShield, "", "maybe"}, {ActNetShield, "x", "on"},
		{ActNetShieldList, "nope", "on"}, {ActNetShieldList, "ads", "--yes"}, {ActNetShieldList, "--lists", "on"},
		{ActNetShieldAllow, "", "--json"}, {ActNetShieldAllow, "", "com"}, {ActNetShieldAllow, "", "a b.com"}, {ActNetShieldAllow, "x", "a.com"},
		{ActNetShieldAllow, "", "javascript:alert(1)"}, {ActNetShieldAllow, "", "1.2.3.4"},
		{ActNetShieldPause, "", "0"}, {ActNetShieldPause, "", "1441"}, {ActNetShieldPause, "", "060"}, {ActNetShieldPause, "", "-5"},
		{ActNetShieldUpdate, "", "x"}, {ActNetShieldForget, "x", ""},
	}
	for _, c := range bad {
		if got, err := Command(c.kind, c.id, c.arg, Exists{}); err == nil {
			t.Errorf("%s %q %q: took it: %q", c.kind, c.id, c.arg, got)
		}
	}
}

func TestNetShieldView(t *testing.T) {
	s := settingsSource()
	v := s.NetShield()
	if !v.On || !v.Filtering || v.Today.Blocked != 415 || len(v.Recent) != 4 || v.Recent[0].Name != "connect.facebook.net" {
		t.Fatalf("%+v", v)
	}
	if len(v.Lists) == 0 || v.Lists[0].ID != "malware" || !v.Lists[0].On || v.Lists[0].Names != 887964 {
		t.Fatalf("lists %+v", v.Lists)
	}
	// Not filtering yet: the service's own words say why.
	s.Shield.Engaged = false
	if v := s.NetShield(); v.Filtering || v.Problem == "" {
		t.Fatalf("%+v", v)
	}
	// Yesterday's counts aren't today's.
	s = settingsSource()
	s.Shield.Stats.Day = "2000-01-01"
	if v := s.NetShield(); v.Today.Blocked != 0 || len(v.Recent) != 4 {
		t.Fatalf("%+v", v.Today)
	}
	if h := s.netShieldSummary(); h.Lists != 2 || !h.On {
		t.Fatalf("%+v", h)
	}
}

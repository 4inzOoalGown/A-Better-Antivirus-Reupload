package netguard

import "testing"

func TestCountRules(t *testing.T) {
	cases := map[string]struct {
		out  string
		want int
	}{
		// What pfctl prints for ABA's anchor on a Mac it never isolated
		// (macOS 26): the anchor is empty, pfctl exits 0. Not isolated.
		"empty anchor": {"No ALTQ support in kernel\nALTQ related functions disabled\npfctl: DIOCGETRULES: Invalid argument", 0},
		"nothing":      {"", 0},
		"only ALTQ":    {"No ALTQ support in kernel\nALTQ related functions disabled", 0},
		// Isolated: the rules isolationRules writes, as pfctl shows them.
		"isolated": {"No ALTQ support in kernel\nALTQ related functions disabled\n" +
			"pass quick on lo0 all flags S/SA keep state\n" +
			"pass out quick inet proto udp from any port = 68 to any port = 67 keep state\n" +
			"pass in quick inet proto udp from any port = 67 to any port = 68 keep state\n" +
			"pass quick inet6 proto ipv6-icmp all keep state\n" +
			"pass out quick inet6 proto udp from any port = 546 to any port = 547 keep state\n" +
			"block drop quick all", 6},
	}
	for name, c := range cases {
		if got := countRules(c.out); got != c.want {
			t.Errorf("%s: %d rules, want %d", name, got, c.want)
		}
	}
	if isolationRules(nil) == "" || countRules(isolationRules([]string{"1.2.3.4"})) != 7 {
		t.Errorf("isolationRules doesn't read back as rules: %q", isolationRules([]string{"1.2.3.4"}))
	}
}

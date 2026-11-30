package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- NetShield ----

func netshieldCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "netshield [on|off|status]",
		Short: "Block malware, ads and trackers for every app (DNS filter)",
		Long: "NetShield answers name lookups for sites on the block lists you switch on (malware and\n" +
			"scams, ads and trackers, adult sites, gambling, and more) with \"nowhere\", for every program on\n" +
			"this " + platform.PC + ", and passes every other lookup to the DNS servers you already use.\n\n" +
			"The lists are public (HaGeZi's DNS blocklists), fetched once a day. If ABA's service stops,\n" +
			"lookups go straight to your DNS servers: your internet never depends on ABA running.",
		Example: "  aba netshield on\n" +
			"  aba netshield lists ads off\n" +
			"  aba netshield allow example.com\n" +
			"  aba netshield pause 60",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			arg := "status"
			if len(args) == 1 {
				arg = strings.ToLower(args[0])
			}
			switch arg {
			case "status":
				return netshieldStatus()
			case "on":
				return netshieldSwitch(true, cmd)
			case "off":
				return netshieldSwitch(false, cmd)
			}
			return exitf("use `aba netshield on`, `off` or `status`")
		},
	}
	c.Flags().String("lists", "", "with on: the lists to switch on, comma-separated (see `aba netshield lists`; default: the ones on before, or malware,ads)")
	lists := &cobra.Command{
		Use:   "lists [<list> on|off]",
		Short: "Show the block lists, or switch one on or off",
		Args:  cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return netshieldLists()
			}
			if len(args) != 2 {
				return exitf("use `aba netshield lists <list> on` or `off`")
			}
			return netshieldList(strings.ToLower(args[0]), strings.ToLower(args[1]))
		},
	}
	allow := &cobra.Command{
		Use:   "allow <site>",
		Short: "Unblock a site (and everything under it)",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return netshieldAllow(args[0], true) },
	}
	unallow := &cobra.Command{
		Use:   "unallow <site>",
		Short: "Let the lists block a site you unblocked again",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return netshieldAllow(args[0], false) },
	}
	pause := &cobra.Command{
		Use:   "pause [minutes|off]",
		Short: "Block nothing for a while (60 minutes unless you say)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a := "60"
			if len(args) == 1 {
				a = strings.ToLower(args[0])
			}
			return netshieldPause(a)
		},
	}
	update := &cobra.Command{
		Use:   "update",
		Short: "Fetch the block lists now",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return netshieldUpdate() },
	}
	forget := &cobra.Command{
		Use:   "forget",
		Short: "Clear the list of recently blocked sites",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return netshieldForget() },
	}
	c.AddCommand(lists, allow, unallow, pause, update, forget)
	return c
}

func netshieldReady() (*config.Config, error) {
	if !netshield.Supported() {
		return nil, exitf("NetShield: %s", netshield.Unsupported())
	}
	if err := requireAdmin(); err != nil {
		return nil, err
	}
	return mustConfig()
}

func saveShield(cfg *config.Config) error {
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	return install.Reload()
}

func catLabel(id string) string {
	if c, ok := netshield.CategoryByID(id); ok {
		return c.Label
	}
	return id
}

func netshieldSwitch(on bool, cmd *cobra.Command) error {
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	if !on {
		cfg.NetShield.On = false
		if err := config.SaveConfig(cfg); err != nil {
			return err
		}
		// Right away, whatever the service is doing.
		if _, err := netshield.Disengage(); err != nil {
			return fmt.Errorf("taking NetShield out of the way: %w", err)
		}
		fmt.Println(ui.Good.Render(ui.IconOK) + " NetShield off" + ui.Dim.Render(": name lookups go straight to your DNS servers again"))
		install.Reload()
		return nil
	}
	cats := cfg.NetShield.Categories
	if s, _ := cmd.Flags().GetString("lists"); s != "" {
		if cats, err = netshield.ParseCategories(s); err != nil {
			return err
		}
	}
	if len(cats) == 0 {
		cats = netshield.DefaultCategories()
	}
	cfg.NetShield.On, cfg.NetShield.Categories = true, netshield.NormalizeCategories(cats)
	if err := saveShield(cfg); err != nil {
		return err
	}
	var names []string
	for _, c := range cfg.NetShield.Categories {
		names = append(names, catLabel(c))
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + " NetShield on" + ui.Dim.Render(": blocking "+strings.Join(names, ", ")+". The lists download in the background."))
	return nil
}

// ShieldStatus is `aba netshield status --json`'s details.
type ShieldStatus struct {
	On         bool                `json:"on"`
	Filtering  bool                `json:"filtering"`
	Servers    string              `json:"servers,omitempty"`
	Categories []string            `json:"categories"`
	Allow      []string            `json:"allow"`
	PausedTill *time.Time          `json:"pausedUntil,omitempty"`
	Today      netshield.StatsView `json:"today"`
}

func netshieldStatus() error {
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	ns := cfg.NetShield
	engaged, servers := netshield.Engaged()
	st := readShieldStats()
	det := ShieldStatus{On: ns.On, Filtering: engaged, Servers: servers, Categories: netshield.NormalizeCategories(ns.Categories), Allow: append([]string{}, ns.Allow...), Today: st}
	if ns.Paused(time.Now()) {
		det.PausedTill = &ns.PausedUntil
	}
	setDetails(det)
	if !ns.On {
		fmt.Println("NetShield is " + ui.Bad.Render("off") + ".  " + ui.Hint("Turn it on:", "aba netshield on"))
		return nil
	}
	state := ui.Good.Render("on")
	if ns.Paused(time.Now()) {
		state = ui.Warn.Render("paused until " + ns.PausedUntil.Local().Format("15:04"))
	}
	fmt.Println("NetShield is " + state + ".  " + ui.Hint("Change:", "aba netshield off | lists | allow <site> | pause"))
	var names []string
	for _, c := range det.Categories {
		names = append(names, catLabel(c))
	}
	rows := [][2]string{{"Blocking", strings.Join(names, ", ")}}
	if engaged {
		then := strings.Trim(strings.TrimPrefix(servers, netshield.Addr), "; ")
		if then != "" {
			then = "  ·  if ABA stops: straight to " + strings.ReplaceAll(then, ";", ", ")
		}
		rows = append(rows, [2]string{"Lookups", "go through NetShield" + ui.Fainter.Render(then)})
	} else if c := netshield.Conflict(); c != "" {
		// Standing back for another program (a VPN): say which, not "yet".
		rows = append(rows, [2]string{"Lookups", ui.Warn.Render("not filtered") + ui.Fainter.Render("  ·  "+c)})
	} else {
		rows = append(rows, [2]string{"Lookups", ui.Warn.Render("not filtered yet") + ui.Fainter.Render("  ·  see `aba doctor` (the lists may still be downloading)")})
	}
	if st.BlockedToday() > 0 {
		var parts []string
		for _, c := range netshield.Categories {
			if n := st.Blocked[c.ID]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", strings.ToLower(c.Label), n))
			}
		}
		rows = append(rows, [2]string{"Blocked today", fmt.Sprintf("%d", st.BlockedTotal) + ui.Fainter.Render("  ·  "+strings.Join(parts, ", "))})
	} else {
		rows = append(rows, [2]string{"Blocked today", "nothing yet"})
	}
	if st.Answered > 0 {
		rows = append(rows, [2]string{"Your DNS", fmt.Sprintf("%d lookups answered today, %.0f ms on average", st.Answered, st.UpstreamAvgMs)})
	}
	if len(ns.Allow) > 0 {
		rows = append(rows, [2]string{"Unblocked", strings.Join(ns.Allow, ", ")})
	}
	fmt.Println(ui.KV(rows))
	if n := len(st.Recent); n > 0 {
		fmt.Println(ui.Dim.Render("Lately blocked:"))
		for _, b := range st.Recent[max(0, n-8):] {
			// (a name some program looked up: only safe characters reach the terminal)
			fmt.Printf("  %s  %s %s\n", ui.Fainter.Render(b.Time.Local().Format("15:04")), netshield.SafeName(b.Name), ui.Fainter.Render("("+strings.ToLower(catLabel(netshield.SafeName(b.Category)))+")"))
		}
	}
	return nil
}

func readShieldStats() netshield.StatsView {
	var v netshield.StatsView
	if b, err := os.ReadFile(netshield.StatsFile()); err == nil {
		json.Unmarshal(b, &v)
	}
	if v.Blocked == nil {
		v.Blocked = map[string]int{}
	}
	if v.Recent == nil {
		v.Recent = []netshield.Block{}
	}
	for i := range v.Recent {
		b := &v.Recent[i]
		b.Name, b.Listed, b.Category = netshield.SafeName(b.Name), netshield.SafeName(b.Listed), netshield.SafeName(b.Category)
	}
	return v
}

func netshieldLists() error {
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	ix := netshield.LoadIndex()
	type row struct {
		ID, Label, Says, Caveat string
		On, Recommended         bool
		Names                   int
		Updated                 *time.Time
		Problem                 string
	}
	var out []row
	for _, c := range netshield.Categories {
		r := row{ID: c.ID, Label: c.Label, Says: c.SaysHere(), Caveat: c.Caveat, On: cfg.NetShield.On && slices.Contains(cfg.NetShield.Categories, c.ID), Recommended: c.Recommended}
		for _, s := range c.Sources {
			st := ix.Sources[s.ID]
			r.Names += st.Count
			if !st.Fetched.IsZero() && (r.Updated == nil || st.Fetched.Before(*r.Updated)) {
				t := st.Fetched
				r.Updated = &t
			}
			if st.LastError != "" {
				r.Problem = st.LastError
			}
		}
		out = append(out, r)
		mark := ui.Fainter.Render("○ off")
		if r.On {
			mark = ui.Good.Render("● on ")
		}
		extra := ""
		if r.Names > 0 {
			extra = fmt.Sprintf("  ·  %d names", r.Names)
		}
		fmt.Printf("  %s  %-10s %s%s\n", mark, c.ID, c.Label, ui.Fainter.Render(extra))
		fmt.Println("              " + ui.Dim.Render(c.SaysHere()))
	}
	setDetails(map[string]any{"lists": out})
	fmt.Println()
	fmt.Println(ui.Dim.Render("Lists by HaGeZi (github.com/hagezi/dns-blocklists, GPL-3.0), fetched by this " + platform.PC + " once a day."))
	fmt.Println(ui.Hint("Change one:", "aba netshield lists <list> on|off"))
	return nil
}

func netshieldList(id, state string) error {
	if _, ok := netshield.CategoryByID(id); !ok {
		_, err := netshield.ParseCategories(id)
		return err
	}
	if state != "on" && state != "off" {
		return exitf("use `aba netshield lists %s on` or `off`", id)
	}
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	cats := slices.DeleteFunc(slices.Clone(cfg.NetShield.Categories), func(c string) bool { return c == id })
	if state == "on" {
		cats = append(cats, id)
	}
	cfg.NetShield.Categories = netshield.NormalizeCategories(cats)
	if state == "on" {
		cfg.NetShield.On = true
	}
	if len(cfg.NetShield.Categories) == 0 {
		cfg.NetShield.On = false
	}
	if err := saveShield(cfg); err != nil {
		return err
	}
	if !cfg.NetShield.On {
		netshield.Disengage()
		fmt.Println(ui.Good.Render(ui.IconOK) + " " + catLabel(id) + " off" + ui.Dim.Render(": no list is on, so NetShield is off"))
		return nil
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + " " + catLabel(id) + " " + state)
	return nil
}

func netshieldAllow(site string, allow bool) error {
	name, err := netshield.ParseSite(site)
	if err != nil {
		return err
	}
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	l := slices.DeleteFunc(slices.Clone(cfg.NetShield.Allow), func(a string) bool { return a == name })
	if allow {
		if len(l) >= config.MaxAllow {
			return exitf("NetShield already lets %d sites through, the most it keeps. Take some off first (aba netshield unallow <site>)", config.MaxAllow)
		}
		l = append(l, name)
		slices.Sort(l)
	} else if len(l) == len(cfg.NetShield.Allow) {
		fmt.Println(ui.Dim.Render(name + " wasn't unblocked: nothing to do"))
		return nil
	}
	cfg.NetShield.Allow = l
	if err := saveShield(cfg); err != nil {
		return err
	}
	if allow {
		fmt.Println(ui.Good.Render(ui.IconOK) + " " + name + " unblocked" + ui.Dim.Render(", and everything under it. Give it up to a minute."))
	} else {
		fmt.Println(ui.Good.Render(ui.IconOK) + " " + name + " is up to the lists again")
	}
	return nil
}

func netshieldPause(a string) error {
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	if !cfg.NetShield.On {
		return exitf("NetShield is off: nothing to pause")
	}
	if a == "off" || a == "0" || a == "resume" {
		cfg.NetShield.PausedUntil = time.Time{}
		if err := saveShield(cfg); err != nil {
			return err
		}
		fmt.Println(ui.Good.Render(ui.IconOK) + " NetShield is blocking again")
		return nil
	}
	n, err := strconv.Atoi(a)
	if err != nil || n < 1 || n > 24*60 {
		return exitf("pause takes a number of minutes, 1 to 1440, or off")
	}
	cfg.NetShield.PausedUntil = time.Now().Add(time.Duration(n) * time.Minute).Truncate(time.Second)
	if err := saveShield(cfg); err != nil {
		return err
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + " NetShield paused until " + cfg.NetShield.PausedUntil.Local().Format("15:04") + ui.Dim.Render(": nothing is blocked till then. Resume early: aba netshield pause off"))
	return nil
}

func netshieldUpdate() error {
	cfg, err := netshieldReady()
	if err != nil {
		return err
	}
	cats := cfg.NetShield.Categories
	if len(cats) == 0 {
		cats = netshield.DefaultCategories()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	step("Fetching the block lists")
	changed, uerr := netshield.Update(ctx, cats, true, nil)
	ix := netshield.LoadIndex()
	total := 0
	for _, s := range netshield.Sources(cats) {
		total += ix.Sources[s.ID].Count
	}
	if cfg.NetShield.On {
		install.Reload()
	}
	if uerr != nil {
		return fmt.Errorf("some lists couldn't be fetched (the copies in use stay): %w", uerr)
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + fmt.Sprintf(" Block lists up to date: %d names (%d changed)", total, changed))
	return nil
}

func netshieldForget() error {
	if _, err := netshieldReady(); err != nil {
		return err
	}
	v := readShieldStats()
	v.Recent = []netshield.Block{}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(netshield.StatsFile(), b, 0o644); err != nil && !os.IsNotExist(err) {
		return err
	}
	svcForgetShield()
	fmt.Println(ui.Good.Render(ui.IconOK) + " The list of recently blocked sites is cleared")
	return nil
}

// svcForgetShield tells the service to forget the recent blocks it holds
// (it saves them every minute): a marker file, then a reload.
func svcForgetShield() {
	os.MkdirAll(netshield.Dir(), 0o755)
	os.WriteFile(netshield.ForgetFile(), nil, 0o644)
	install.Reload()
}

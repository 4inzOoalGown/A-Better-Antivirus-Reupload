package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// ---- ransomware undo (docs/ransomware-undo.md) ----

func undoCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "undo [on|off]",
		Short: "Ransomware undo: copies of your files to restore after a catch",
		Long: "With ransomware undo on, ABA keeps the system's own point-in-time copies of your disk (Windows:\n" +
			"shadow copies, the kind System Restore makes; Mac: APFS snapshots). After ABA stops ransomware,\n" +
			"it shows which of your files the attack changed and puts them back as they were before it started.\n\n" +
			"It uses disk space, so it's off until you turn it on. ABA never deletes copies it didn't make.\n" +
			"Ransomware running as administrator can delete the copies; ABA tells you if that happens.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				switch strings.ToLower(args[0]) {
				case "on":
					return undoOn(cmd)
				case "off":
					return undoOff(cmd)
				}
				return exitf("use `aba undo on` or `aba undo off` (see `aba undo --help`)")
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			st, _ := config.LoadState()
			s := undo.StatusOf(undo.Sys(), cfg, st, time.Now())
			setDetails(s)
			printUndoStatus(s)
			return nil
		},
	}
	sets := func(c *cobra.Command) {
		c.Flags().String("every", "", "how often to take a copy: 2h, 4h, 8h or 24h")
		c.Flags().String("keep", "", "how long to keep copies: 1d, 3d or 7d")
		c.Flags().Int("cap", 0, "the most of the disk ABA's copies may take, in percent: 2, 3 or 5 (Windows only; default 3)")
	}
	on := &cobra.Command{Use: "on", Short: "Turn it on (and take the first copy)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return undoOn(cmd) }}
	sets(on)
	off := &cobra.Command{Use: "off", Short: "Turn it off (ABA's copies age out by themselves)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return undoOff(cmd) }}
	off.Flags().Bool("delete-copies", false, "also delete ABA's copies now (asks first; a terminal only)")
	set := &cobra.Command{Use: "set", Short: "Change how often copies are taken, how long they're kept, how much room they take", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if err := undoSettings(cmd, cfg); err != nil {
				return err
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + undoSettingsLine(cfg.Undo))
			if unlock, err := undo.Lock(2 * time.Minute); err == nil && cfg.Undo.On {
				defer unlock()
				if err := undo.Refit(undo.Sys(), cfg); err != nil {
					fmt.Println(ui.Warn.Render(ui.IconWarn) + " Couldn't change Windows' shadow storage limit: " + err.Error())
				}
			}
			return install.Reload()
		}}
	sets(set)
	now := &cobra.Command{Use: "now", Short: "Take a copy now", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if !cfg.Undo.On {
				return exitf("ransomware undo is off (turn it on: aba undo on)")
			}
			return undoTake(cfg)
		}}
	list := &cobra.Command{Use: "list", Short: "Every copy of your disk on this " + platform.PC + " (ABA's and the system's)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			all, err := undo.All(undo.Sys(), cfg.User)
			if err != nil {
				return err
			}
			if all == nil {
				all = []undo.Copy{}
			}
			setDetails(all)
			if len(all) == 0 {
				fmt.Println("There are no copies of your disk.")
				return nil
			}
			for _, c := range all {
				mark := ui.Dim.Render(c.Kind)
				if c.Ours {
					mark = ui.Good.Render(c.Kind)
				}
				fmt.Printf("%s  %s  %s\n", c.Created.Local().Format("Mon Jan 2 15:04"), mark, ui.Dim.Render(c.ID))
			}
			return nil
		}}
	plan := func(use, short string, restore bool) *cobra.Command {
		c := &cobra.Command{Use: use, Short: short, Args: cobra.MaximumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error { return undoPlan(cmd, args, restore) }}
		c.Flags().StringArray("path", nil, "only this file or folder (may be given more than once)")
		c.Flags().String("from", "", "restore from this copy (see aba undo list) instead of the automatic choice")
		if restore {
			c.Flags().Bool("unsure", false, "also restore the files that changed while it ran without looking encrypted")
			c.Flags().String("plan", "", "the preview's digest: restore only if a fresh look finds exactly that (the app passes it)")
		}
		return c
	}
	c.AddCommand(on, off, set, now, list,
		plan("preview [alert-id]", "What a restore would do, changing nothing (the dry run)", false),
		plan("restore [alert-id]", "Put back the files an attack changed (asks first)", true))
	return c
}

func undoSettings(cmd *cobra.Command, cfg *config.Config) error {
	if v, _ := cmd.Flags().GetString("every"); v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "h"))
		if err != nil || !hasInt(config.UndoEvery, n) {
			return exitf("--every takes 2h, 4h, 8h or 24h")
		}
		cfg.Undo.EveryHours = n
	}
	if v, _ := cmd.Flags().GetString("keep"); v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "d"))
		if err != nil || !hasInt(config.UndoKeep, n) {
			return exitf("--keep takes 1d, 3d or 7d")
		}
		cfg.Undo.KeepDays = n
	}
	if n, _ := cmd.Flags().GetInt("cap"); n != 0 {
		if !hasInt(config.UndoCap, n) {
			return exitf("--cap takes 2, 3 or 5")
		}
		cfg.Undo.CapPercent = n
	}
	return nil
}

func hasInt(l []int, n int) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

func undoSettingsLine(u config.Undo) string {
	p := undo.PolicyOf(u)
	keep := fmt.Sprintf("kept %d days", int(p.Keep.Hours()/24))
	if p.Keep == 24*time.Hour {
		keep = "kept a day"
	}
	if p.Keep < 24*time.Hour || undo.MaxKeep > 0 {
		keep = "kept for a day (macOS deletes them after that)"
	}
	s := fmt.Sprintf("A copy every %d hours, %s", int(p.Every.Hours()), keep)
	if runtime.GOOS == "windows" {
		s += fmt.Sprintf(", at most %d%% of the disk", p.CapPercent)
	}
	return s + "."
}

func undoOn(cmd *cobra.Command) error {
	sys := undo.Sys()
	if err := sys.Supported(); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	if err := undoSettings(cmd, cfg); err != nil {
		return err
	}
	was := cfg.Undo.On
	cfg.Undo.On = true
	if !was {
		cfg.Undo.OnSince = time.Now()
	}
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + " Ransomware undo on" + ui.Dim.Render(". "+undoSettingsLine(cfg.Undo)))
	install.Reload()
	if was && !undo.DueNow(sys, cfg, time.Now()) {
		return nil
	}
	return undoTake(cfg)
}

func undoTake(cfg *config.Config) error {
	unlock, err := undo.Lock(2 * time.Minute)
	if err != nil {
		return err
	}
	defer unlock()
	step("Taking a copy of your disk")
	fmt.Println(ui.Dim.Render("Taking a copy of your disk (a few seconds)…"))
	made, skipped, err := undo.Take(undo.Sys(), cfg, time.Now())
	for _, c := range made {
		fmt.Println(ui.Good.Render(ui.IconOK) + " Copy taken, " + c.Created.Local().Format("15:04") + ui.Dim.Render("  "+c.ID))
	}
	for _, s := range skipped {
		fmt.Println(ui.Warn.Render(ui.IconWarn) + " No copy: " + s)
	}
	if err != nil {
		return fmt.Errorf("couldn't take a copy: %w", err)
	}
	if len(made) == 0 && len(skipped) > 0 {
		return errors.New("no copy was taken: " + strings.Join(skipped, "; "))
	}
	return nil
}

func undoOff(cmd *cobra.Command) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	del, _ := cmd.Flags().GetBool("delete-copies")
	if del && (yesMode || !ui.IsTTY()) {
		// Only a person at a terminal: whatever clicks "off" in the app must
		// not take the copies with it.
		return exitf("--delete-copies asks first: run it in a terminal, without --yes")
	}
	if del {
		ok := false
		huh.NewConfirm().Title("Delete ABA's copies of your disk now?").
			Description("Files can't be put back from them any more. (Turned off without this, they age out by themselves.)").
			Affirmative("Delete them").Negative("Cancel").Value(&ok).WithTheme(theme()).Run()
		if !ok {
			return exitf("nothing was changed")
		}
	}
	unlock, err := undo.Lock(2 * time.Minute)
	if err != nil {
		return err
	}
	defer unlock()
	cfg.Undo.On = false
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	install.Reload()
	if !del {
		lines := undo.Off(undo.Sys())
		msg := "no new copies"
		if len(lines) > 0 {
			msg += "; " + strings.Join(lines, "; ")
		}
		fmt.Println(ui.Good.Render(ui.IconOK) + " Ransomware undo off" + ui.Dim.Render(": "+msg))
		return nil
	}
	lines, err := undo.TurnOff(undo.Sys())
	fmt.Println(ui.Good.Render(ui.IconOK) + " Ransomware undo off" + ui.Dim.Render(": "+strings.Join(lines, "; ")))
	return err
}

func printUndoStatus(s undo.Status) {
	switch {
	case !s.Supported:
		fmt.Println("Ransomware undo: " + ui.Dim.Render(s.Why))
		return
	case !s.On:
		fmt.Println("Ransomware undo is " + ui.Bad.Render("off") + ".  " + ui.Hint("Turn on:", "aba undo on"))
		if s.Copies > 0 {
			left := fmt.Sprintf("ABA's %d copies are left to age out (files can still be put back from them).", s.Copies)
			if s.Copies == 1 {
				left = "ABA's copy is left to age out (files can still be put back from it)."
			}
			fmt.Println(ui.Dim.Render(left))
		}
		return
	}
	fmt.Println("Ransomware undo is " + ui.Good.Render("on") + ".")
	u := config.Undo{EveryHours: s.EveryHours, KeepDays: s.KeepDays, CapPercent: s.CapPercent}
	fmt.Println(ui.Dim.Render(undoSettingsLine(u)))
	if s.Copies == 0 {
		fmt.Println("No copy yet.")
	} else {
		fmt.Printf("%d cop%s, the newest from %s, the oldest from %s.\n", s.Copies, map[bool]string{true: "y", false: "ies"}[s.Copies == 1],
			s.Newest.Local().Format("Mon 15:04"), s.Oldest.Local().Format("Mon 15:04"))
	}
	if s.Held > 0 {
		fmt.Println(ui.Dim.Render(fmt.Sprintf("%d kept longer for a ransomware catch.", s.Held)))
	}
	for _, d := range s.Disks {
		line := fmt.Sprintf("%s: %s free of %s", diskName(d.Volume), undo.Size(d.Free), undo.Size(d.Total))
		if d.Known {
			line += fmt.Sprintf("; all shadow copies take %s", undo.Size(d.Used))
			switch {
			case d.Max < 0:
				line += " (no limit)"
			case d.Max > 0:
				line += " of at most " + undo.Size(d.Max)
			}
		}
		fmt.Println(ui.Dim.Render(line + "."))
	}
	for _, n := range s.Notes {
		fmt.Println(ui.Dim.Render(n + "."))
	}
	if s.Problem != "" {
		fmt.Println(ui.Bad.Render(ui.IconBad) + " " + s.Problem)
	} else if s.Warn != "" {
		fmt.Println(ui.Warn.Render(ui.IconWarn) + " " + s.Warn)
	}
}

func diskName(vol string) string { return undo.DiskName(vol) }

func undoPlan(cmd *cobra.Command, args []string, restore bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	only, _ := cmd.Flags().GetStringArray("path")
	from, _ := cmd.Flags().GetString("from")
	for i, p := range only {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		only[i] = filepath.Clean(abs)
	}
	req := undo.Request{From: from, Only: only, Now: time.Now(), Proc: func(pid uint32) (time.Time, string, bool) {
		t, err := procinfo.StartedAt(pid)
		if err != nil {
			return time.Time{}, "", false
		}
		img, _ := procinfo.ImagePath(pid)
		return t, img, true
	}}
	if len(args) == 1 {
		a, err := alerts.Load(args[0])
		if err != nil {
			return err
		}
		if !undo.Offer(a) && from == "" {
			return exitf("undo is for a critical catch of a program that went at your files, and this isn't one. To put back files from a copy anyway: aba undo restore --path <folder> --from <copy> (see aba undo list)")
		}
		req.Alert = a
	} else if from == "" {
		return exitf("say which catch (aba undo %s <alert-id>), or which copy (--from, see aba undo list)", cmd.Name())
	}
	// One at a time with the service's work on the copies: nothing is let
	// go of between the look and the restore.
	unlock, err := undo.Lock(2 * time.Minute)
	if err != nil {
		return err
	}
	defer unlock()
	st, _ := config.LoadState()
	step("Comparing your files with the copy from before")
	fmt.Println(ui.Dim.Render("Comparing your files with the copy from before (this can take a minute)…"))
	plan, opened, err := undo.PlanFor(undo.Sys(), cfg, st, req)
	if err != nil {
		if plan != nil {
			setDetails(plan)
		}
		return err
	}
	defer opened.Close()
	printPlan(plan)
	if !restore {
		setDetails(plan)
		return nil
	}
	unsure, _ := cmd.Flags().GetBool("unsure")
	// The restore is the preview it was asked from: if a fresh look finds
	// anything different (a file, a folder, the copy), nothing is done.
	if want, _ := cmd.Flags().GetString("plan"); want != "" && want != plan.Digest {
		setDetails(plan)
		return exitf("your files changed since the preview, so nothing was restored: look again (aba undo preview), then restore")
	}
	n := plan.Counts.Restore
	if unsure {
		n += plan.Counts.Unsure
	}
	if n == 0 {
		setDetails(plan)
		fmt.Println("Nothing to restore.")
		return nil
	}
	if !yesMode && ui.IsTTY() {
		ok := false
		huh.NewConfirm().Title(fmt.Sprintf("Restore %d file(s)?", n)).
			Description("Each damaged file is kept next to it, renamed \"(damaged copy)\". Nothing is overwritten.").
			Affirmative("Restore").Negative("Cancel").Value(&ok).WithTheme(theme()).Run()
		if !ok {
			return exitf("nothing was changed")
		}
	}
	last := time.Time{}
	out := undo.Restore(plan, undo.Env{Person: cfg.User.SID, Readers: opened.Readers, Bait: undoBait(st), Unsure: unsure,
		Progress: func(done, total int) {
			if time.Since(last) > 2*time.Second || done == total {
				last = time.Now()
				step(fmt.Sprintf("Restored %d of %d files", done, total))
			}
		}})
	undo.Record(&out)
	if plan.Alert != "" && len(out.Restored) > 0 {
		alerts.Update(plan.Alert, func(a *alerts.Alert) { a.Undone = out.At })
	}
	if plan.Alert != "" && len(out.Failed) == 0 {
		undo.ReleaseFor(plan.Alert)
	}
	setDetails(out)
	fmt.Printf("%s Restored %d file(s) (%s).\n", ui.Good.Render(ui.IconOK), len(out.Restored), undo.Size(out.Bytes))
	for _, d := range out.Restored {
		if d.As != "" {
			fmt.Println(ui.Dim.Render("  " + d.Path + " came back as " + filepath.Base(d.As) + " (something new is in its place)"))
		}
	}
	if len(out.Failed) > 0 {
		fmt.Printf("%s %d couldn't be restored:\n", ui.Bad.Render(ui.IconBad), len(out.Failed))
		for i, d := range out.Failed {
			if i == 20 {
				fmt.Println(ui.Dim.Render(fmt.Sprintf("  …and %d more (see %s)", len(out.Failed)-20, out.Record)))
				break
			}
			fmt.Println("  " + d.Path + ui.Dim.Render(": "+d.Err))
		}
		return fmt.Errorf("%d file(s) couldn't be restored", len(out.Failed))
	}
	if out.Record != "" {
		fmt.Println(ui.Dim.Render("A record of what was done: " + out.Record))
	}
	return nil
}

func undoBait(st *config.State) func(string) bool { return undo.BaitTest(st) }

func printPlan(p *undo.Plan) {
	for _, c := range p.Copies {
		fmt.Printf("From the copy of %s (%s, %s).\n", c.Created.Local().Format("Mon Jan 2 15:04"), c.Kind, ui.Dim.Render(c.ID))
	}
	if !p.Manual && p.Program != "" {
		fmt.Println(ui.Dim.Render(fmt.Sprintf("%s ran from %s to %s.", p.Program, p.From.Local().Format("Jan 2 15:04:05"), p.To.Local().Format("15:04:05"))))
	}
	for _, n := range p.Notes {
		fmt.Println(ui.Warn.Render(ui.IconWarn) + " " + n)
	}
	show := func(title string, items []undo.Item, n int) {
		if n == 0 {
			return
		}
		fmt.Printf("\n%s (%d)\n", ui.Bold.Render(title), n)
		for i, it := range items {
			if i == 15 && !jsonMode {
				fmt.Println(ui.Dim.Render(fmt.Sprintf("  …and %d more", n-15)))
				break
			}
			fmt.Println("  " + it.Path + ui.Dim.Render("  "+it.Why))
		}
	}
	show("To restore", p.Restore, p.Counts.Restore)
	show("Changed while it ran, but not scrambled (left as they are; --unsure restores them)", p.Unsure, p.Counts.Unsure)
	show("New files that appeared while it ran (left where they are: check, then delete them)", p.New, p.Counts.New)
	show("Changed, left as they are", p.Kept, p.Counts.Kept)
	show("Not touched", p.Skipped, p.Counts.Skipped)
	if p.Counts.Restore == 0 && p.Counts.Unsure == 0 {
		fmt.Println("\nNothing of yours needs restoring.")
	} else {
		fmt.Printf("\n%d file(s) to restore, %s.\n", p.Counts.Restore, undo.Size(p.Counts.Bytes))
	}
	if p.Incomplete {
		fmt.Println(ui.Warn.Render(ui.IconWarn) + fmt.Sprintf(" Stopped looking after %d files.", p.Scanned))
	}
}

package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/autopsy"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/takedown"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- ioc: where a caught program was sending, and shutting it down ----

// takedownClient deletes webhooks (a var for tests).
var takedownClient = &takedown.Client{}

func iocCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "ioc",
		Short: "Where a caught program was sending, and shutting its webhook down",
		Long: "The addresses the autopsy found a caught program sending to, numbered (aba ioc list <alert-id>).\n\n" +
			"A Discord webhook can be deleted by whoever has its address: aba ioc webhook-delete <alert-id> <n> does that,\n" +
			"with one request to Discord and nothing of yours in it, and the thief's program can't send there any more.\n" +
			"A Telegram bot can only be shut down by Telegram: aba ioc bot-report <alert-id> <n> writes the report for you\n" +
			"to send. ABA never uses the bot's key itself.",
	}
	c.AddCommand(iocListCmd(), webhookDeleteCmd(), botReportCmd())
	return c
}

// addressAt is the n-th (from 1) address the autopsy of alert a found.
func addressAt(a *alerts.Alert, arg string) (int, alerts.Address, error) {
	if a.Autopsy == nil || len(a.Autopsy.Addresses) == 0 {
		return 0, alerts.Address{}, exitf("ABA found no address this program was sending to (alert %s)", a.ID)
	}
	n, err := strconv.Atoi(arg)
	if err != nil || n < 1 || n > len(a.Autopsy.Addresses) || len(arg) > 4 {
		return 0, alerts.Address{}, exitf("no address %q: the numbers are 1 to %d (aba ioc list %s)", arg, len(a.Autopsy.Addresses), alerts.ShortID(a.ID))
	}
	return n, a.Autopsy.Addresses[n-1], nil
}

func iocListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <alert-id>",
		Short: "Number the addresses a caught program was sending to",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			if a.Autopsy == nil || len(a.Autopsy.Addresses) == 0 {
				fmt.Println(ui.Dim.Render("ABA found no address this program was sending to."))
				setDetails(map[string]any{"addresses": []any{}})
				return nil
			}
			type row struct {
				N        int              `json:"n"`
				Kind     string           `json:"kind"`
				Value    string           `json:"value"`
				Where    string           `json:"where"`
				Takedown *alerts.Takedown `json:"takedown,omitempty"`
			}
			var rows []row
			id := alerts.ShortID(a.ID)
			for i, ad := range a.Autopsy.Addresses {
				rows = append(rows, row{N: i + 1, Kind: ad.Kind, Value: ad.Value, Where: ad.Where, Takedown: a.TakedownOf(ad.Value)})
				line := fmt.Sprintf("%3d. %-16s %s", i+1, ad.Kind, ad.Value)
				fmt.Println(line)
				switch t := a.TakedownOf(ad.Value); {
				case t != nil:
					fmt.Println("     " + ui.Dim.Render(t.Words+" ("+t.Time.Local().Format("Jan 2 15:04")+")"))
					if !t.Done() {
						fmt.Println("     " + ui.Hint("Try again:", fmt.Sprintf("aba ioc webhook-delete %s %d", id, i+1)))
					}
				case ad.Kind == autopsy.KindDiscord:
					fmt.Println("     " + ui.Hint("Shut it down:", fmt.Sprintf("aba ioc webhook-delete %s %d", id, i+1)))
				case ad.Kind == autopsy.KindTelegram:
					fmt.Println("     " + ui.Hint("Report it to Telegram:", fmt.Sprintf("aba ioc bot-report %s %d", id, i+1)))
				}
			}
			setDetails(map[string]any{"addresses": rows})
			return nil
		},
	}
}

func webhookDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "webhook-delete <alert-id> <n>",
		Short: "Delete the Discord webhook a caught program was sending to",
		Long: "Deletes the n-th address of `aba ioc list <alert-id>`, which must be a Discord webhook: one DELETE request to\n" +
			"the webhook's own address, which Discord allows anyone holding it to make. Nothing of yours is sent. What\n" +
			"happened is kept in the alert (deleted, already gone, failed, or Discord asked to wait).",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			st, _ := config.LoadState()
			isolated := st != nil && st.Isolation != nil
			n, t, err := deleteWebhook(context.Background(), a, args[1], isolated, func(fn func(*alerts.Alert)) error {
				_, err := alerts.Update(a.ID, fn)
				return err
			})
			if err != nil {
				return err
			}
			setDetails(map[string]any{"n": n, "takedown": t})
			if t.Done() {
				fmt.Println(ui.Good.Render(ui.IconOK) + " " + t.Words)
				return nil
			}
			return exitf("%s", t.Words) // (kept in the alert: the report says so too)
		},
	}
}

// deleteWebhook shuts down the n-th address (arg) of alert a, which must be
// a Discord webhook, and keeps what came of it in the alert (save). One
// that's gone already isn't asked about again; one Discord asked to wait
// for isn't asked before then; nothing is tried while this computer is cut
// off from the internet (isolated). Returns the address's number and the
// takedown, or why nothing was tried.
func deleteWebhook(ctx context.Context, a *alerts.Alert, arg string, isolated bool, save func(func(*alerts.Alert)) error) (int, alerts.Takedown, error) {
	n, ad, err := addressAt(a, arg)
	if err != nil {
		return 0, alerts.Takedown{}, err
	}
	if ad.Kind != autopsy.KindDiscord {
		if ad.Kind == autopsy.KindTelegram {
			return n, alerts.Takedown{}, exitf("address %d is a Telegram bot: nobody but Telegram can shut one down. aba ioc bot-report %s %d writes the report", n, alerts.ShortID(a.ID), n)
		}
		return n, alerts.Takedown{}, exitf("address %d isn't a Discord webhook: ABA only deletes those", n)
	}
	if t := a.TakedownOf(ad.Value); t != nil {
		switch {
		case t.Done():
			return n, *t, nil
		case t.State == alerts.TakedownLimited && timeNow().Before(t.RetryAt):
			return n, alerts.Takedown{}, exitf("Discord asked to wait: try again after %s", t.RetryAt.Local().Format("15:04:05"))
		}
	}
	if isolated {
		return n, alerts.Takedown{}, exitf("this %s is offline: ABA cut it off from the internet after a catch, so it can't reach Discord. Reconnect it first (once the caught program is killed: aba release), then try again", platform.PC)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res := takedownClient.DeleteWebhook(ctx, ad.Value)
	t := alerts.Takedown{Kind: ad.Kind, Value: ad.Value, State: res.State, Words: res.Words, Time: timeNow()}
	if res.State == takedown.Limited {
		t.RetryAt = t.Time.Add(res.RetryAfter)
	}
	if err := save(func(x *alerts.Alert) { x.SetTakedown(t) }); err != nil {
		return n, t, fmt.Errorf("%s; and it couldn't be noted in the alert: %w", res.Words, err)
	}
	return n, t, nil
}

func botReportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "bot-report <alert-id> <n>",
		Short: "Write a report for Telegram about the bot a caught program was sending to",
		Long: "Only Telegram can shut a bot down. This writes the email for its abuse desk (" + takedown.AbuseAddress + ") about the\n" +
			"n-th address of `aba ioc list <alert-id>`: the bot's ID and token and the program's fingerprint, nothing of\n" +
			"yours. ABA sends nothing: you send it, from any device. (ABA never uses the bot's token: an outsider can't\n" +
			"delete a bot, and logging it out only keeps it off Telegram for ten minutes.)",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			n, ad, err := addressAt(a, args[1])
			if err != nil {
				return err
			}
			if ad.Kind != autopsy.KindTelegram {
				return exitf("address %d isn't a Telegram bot", n)
			}
			sha := ""
			if a.Process != nil {
				sha = a.Process.SHA256
			}
			r, err := takedown.BotReport(ad.Value, sha, a.Time)
			if err != nil {
				return err
			}
			setDetails(map[string]any{"n": n, "report": r})
			fmt.Println(ui.Heading("To") + "\n  " + r.To)
			fmt.Println(ui.Heading("Subject") + "\n  " + r.Subject)
			fmt.Println(ui.Heading("Message"))
			for _, l := range strings.Split(strings.TrimRight(r.Body, "\n"), "\n") {
				fmt.Println("  " + l)
			}
			fmt.Println()
			for _, l := range r.Notes {
				fmt.Println(ui.Dim.Render(l))
			}
			return nil
		},
	}
}

// ---- alerts done: "Do these now", ticked off ----

// stepOf finds step arg of alert a's "Do these now" (alerts.Todo): by its
// number (from 1), or by its ID (alerts.StepKey, what the app sends).
func stepOf(a *alerts.Alert, arg string) (key, text string, steps []string, err error) {
	steps, _ = alerts.Todo(a)
	if len(steps) == 0 {
		return "", "", nil, exitf("alert %s has no steps to tick off", alerts.ShortID(a.ID))
	}
	if n, err := strconv.Atoi(arg); err == nil && len(arg) <= 3 {
		if n < 1 || n > len(steps) {
			return "", "", nil, exitf("no step %d: the steps are 1 to %d", n, len(steps))
		}
		return alerts.StepKey(steps[n-1]), steps[n-1], steps, nil
	}
	for _, s := range steps {
		if alerts.StepKey(s) == arg {
			return arg, s, steps, nil
		}
	}
	return "", "", nil, exitf("alert %s has no step %q (the list may have changed: look again)", alerts.ShortID(a.ID), arg)
}

func alertsDoneCmd() *cobra.Command {
	var undo bool
	c := &cobra.Command{
		Use:   "done <alert-id> <step>",
		Short: "Tick off a step of what to do after a catch",
		Long: "Ticks off step <step> of the alert's \"Do these now\" (its number, as aba alerts show and aba autopsy print\n" +
			"them, or the step's ID from the app). --undo takes the tick away. The ticks are kept in the alert.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			key, text, steps, err := stepOf(a, args[1])
			if err != nil {
				return err
			}
			a, err = alerts.Update(a.ID, func(x *alerts.Alert) { x.SetTick(key, !undo) })
			if err != nil {
				return err
			}
			done := 0
			for _, s := range steps {
				if a.Ticked(alerts.StepKey(s)) {
					done++
				}
			}
			setDetails(map[string]any{"step": key, "done": !undo, "doneCount": done, "total": len(steps)})
			word := "Done"
			if undo {
				word = "Not done"
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + word + ": " + text)
			fmt.Println(ui.Dim.Render(fmt.Sprintf("%d of %d done.", done, len(steps))))
			return nil
		},
	}
	c.Flags().BoolVar(&undo, "undo", false, "take the tick away")
	return c
}

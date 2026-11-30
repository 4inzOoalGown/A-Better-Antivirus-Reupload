//go:build linux || darwin

package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
)

// appCmds: `aba app grant`, what the desktop app runs through the system's
// administrator prompt (pkexec on Linux, AppleScript's "with administrator
// privileges" on macOS) when it's opened from the launcher: a one-time
// ticket from the service that gives that app its full view
// (docs/app-unix.md). Not for typing.
func appCmds() []*cobra.Command {
	c := &cobra.Command{Use: "app", Hidden: true}
	var uidFlag int
	grant := &cobra.Command{
		Use:  "grant",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if os.Geteuid() != 0 {
				return errors.New("this is for the ABA app, through the administrator prompt")
			}
			uid, err := grantUID(uidFlag)
			if err != nil {
				return err
			}
			u := uint32(uid)
			var m apphelp.Minted
			if err := (&apphelp.Client{}).Get(apphelp.Request{Op: apphelp.OpMint, UID: &u}, &m); err != nil {
				return err
			}
			fmt.Println(m.Ticket)
			return nil
		},
	}
	grant.Flags().IntVar(&uidFlag, "uid", -1, "the person the app runs as")
	c.AddCommand(grant)
	return []*cobra.Command{c}
}

// grantUID is whom the ticket is for: the person pkexec or sudo says asked
// (they know; the app's word doesn't count over theirs), else what the app
// said (macOS's administrator prompt doesn't say who asked; the password
// was an administrator's either way).
func grantUID(flag int) (int, error) {
	for _, k := range []string{"PKEXEC_UID", "SUDO_UID"} {
		if v := os.Getenv(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return 0, fmt.Errorf("odd %s", k)
			}
			if flag >= 0 && flag != n {
				return 0, errors.New("that isn't who asked")
			}
			return n, nil
		}
	}
	if flag < 0 {
		return 0, errors.New("whom for? (--uid)")
	}
	return flag, nil
}

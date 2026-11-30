package cli

import "github.com/spf13/cobra"

// appCmds: on Windows the app runs as administrator itself.
func appCmds() []*cobra.Command { return nil }

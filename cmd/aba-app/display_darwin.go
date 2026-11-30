package main

// pinDisplay: on macOS the service starts the app in the console session
// (launchctl asuser, from the owner of /dev/console): nothing the person's
// programs set says which screen.
func pinDisplay() error { return nil }

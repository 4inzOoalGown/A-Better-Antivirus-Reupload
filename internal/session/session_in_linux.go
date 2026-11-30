package session

// LaunchWithInputIn runs exe as the person with uid sessionID (on Linux the
// service's "session" for a person is their uid), with input on its
// standard input.
func LaunchWithInputIn(sessionID uint32, exe string, input []byte, args ...string) error {
	return launch(sessionID, exe, input, args)
}

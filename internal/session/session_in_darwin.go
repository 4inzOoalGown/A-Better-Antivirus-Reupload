package session

// LaunchWithInputIn: only the person at the screen has a session to show
// anything in.
func LaunchWithInputIn(sessionID uint32, exe string, input []byte, args ...string) error {
	_, err := LaunchWithInput(exe, input, args...)
	return err
}

package appsec

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The access list of the WebView2 runtime's EmbeddedBrowserWebView.dll on a
// Windows 11 x64 PC with the Microsoft 365 app (Microsoft.MicrosoftOfficeHub):
// Windows gives that app read and execute through a conditional entry (XA).
// The app refused to open there ("unexpected access entry type 9") before
// conditional entries were read (release 0.11 test, x64 lab).
const officeHubDLL = `O:BAG:SYD:AI(A;ID;0x1200a9;;;S-1-15-3-1024-3635283841-2530182609-996808640-1887759898-3848208603-3313616867-983405619-2501854204)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;RC)(XA;ID;0x1200a9;;;BU;(WIN://SYSAPPID Contains "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe"))(A;ID;0x1200a9;;;S-1-15-2-930279079-3258969966-1203931420-3379063298-1496040207-3203565093-3038441310)(A;ID;FR;;;BU)(A;ID;0x1200a9;;;S-1-15-3-1024-3424233489-972189580-2057154623-747635277-1604371224-316187997-3786583170-1043257646)(A;ID;0x1200a9;;;S-1-15-3-1024-2302894289-466761758-1166120688-1039016420-2430351297-4240214049-4028510897-3317428798)(A;ID;0x1200a9;;;AC)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;S-1-15-2-2)`

func writersOf(t *testing.T, sddl string) ([]string, error) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SDDL %s: %v", sddl, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	aces, err := readACEs(dacl)
	if err != nil {
		return nil, err
	}
	return UntrustedWriters(owner.String(), aces), nil
}

func TestReadACEsConditionalEntries(t *testing.T) {
	// The real one: read-only for everyone but SYSTEM and Administrators.
	if w, err := writersOf(t, officeHubDLL); err != nil || len(w) != 0 {
		t.Errorf("Office Hub's conditional read entry: writers %q, err %v (want none, no error)", w, err)
	}
	// A conditional entry that lets Users write is caught like a plain one.
	w, err := writersOf(t, `O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FA;;;BU;(WIN://SYSAPPID Contains "Some.App_1"))`)
	if err != nil || len(w) != 1 || !strings.HasPrefix(w[0], "S-1-5-32-545 ") {
		t.Errorf("conditional write for Users: writers %q, err %v (want Users)", w, err)
	}
	// A conditional deny takes nothing away from what's counted.
	w, err = writersOf(t, `O:BAG:SYD:(XD;;FA;;;BU;(WIN://SYSAPPID Contains "Some.App_1"))(A;;FA;;;SY)(A;;0x1301bf;;;BU)`)
	if err != nil || len(w) != 1 {
		t.Errorf("conditional deny: writers %q, err %v (want Users)", w, err)
	}
	// Object entries are still refused.
	if _, err := writersOf(t, `O:BAG:SYD:(A;;FA;;;SY)(OA;;WP;bf967a7f-0de6-11d0-a285-00aa003049e2;;BU)`); err == nil {
		t.Error("an object entry was read")
	}
}

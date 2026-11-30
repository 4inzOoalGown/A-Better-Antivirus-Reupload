package watchdog

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The task is well-formed XML that runs the script with Windows' script
// host, for Users, and the script names ABA's own service and program.
func TestTaskAndScript(t *testing.T) {
	x := strings.Replace(taskXML(), `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	var task struct {
		Principal string `xml:"Principals>Principal>GroupId"`
		Command   string `xml:"Actions>Exec>Command"`
		Arguments string `xml:"Actions>Exec>Arguments"`
		Event     string `xml:"Triggers>EventTrigger>Subscription"`
	}
	if err := xml.Unmarshal([]byte(x), &task); err != nil {
		t.Fatalf("task XML: %v", err)
	}
	if task.Principal != "S-1-5-32-545" || !strings.HasSuffix(strings.ToLower(task.Command), `\system32\wscript.exe`) ||
		!strings.Contains(task.Arguments, scriptFile()) || strings.Contains(task.Arguments, "//B") || !strings.Contains(task.Event, "'"+paths.ServiceDisplayName+"'") {
		t.Fatalf("task: %+v", task)
	}
	s := script()
	for _, want := range []string{jsString(paths.ServiceName), jsString(paths.InstalledService()), "Win32_Service", "Popup"} {
		if !strings.Contains(s, want) {
			t.Fatalf("script lacks %s:\n%s", want, s)
		}
	}
	if b := utf16File("A"); len(b) != 4 || b[0] != 0xFF || b[1] != 0xFE || b[2] != 'A' {
		t.Fatalf("utf16: %v", b)
	}
}

package svcctl

import "testing"

// `aba doctor` shows the program the unit runs: the one ABA wrote there.
func TestProgramOfTheUnit(t *testing.T) {
	exe := "/usr/lib/file access monitor/famsvc"
	if got, err := execStart(unitText(exe)); err != nil || got != exe {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := execStart("[Unit]\nDescription=x\n"); err == nil {
		t.Fatal("a unit with no ExecStart")
	}
}

package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

const configDir = ".config"

// systemLanguages: the locale settings, as programs read them (LANGUAGE is
// a list).
func systemLanguages() []string {
	var l []string
	if v := os.Getenv("LANGUAGE"); v != "" {
		l = append(l, strings.Split(v, ":")...)
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" && v != "C" && v != "POSIX" {
			l = append(l, v)
		}
	}
	return l
}

// systemTheme: GNOME's (and most desktops') colour scheme, when it says.
func systemTheme() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if b, err := exec.CommandContext(ctx, "gsettings", "get", "org.gnome.desktop.interface", "color-scheme").Output(); err == nil {
		if strings.Contains(string(b), "dark") {
			return "dark"
		}
		if strings.Contains(string(b), "light") || strings.Contains(string(b), "default") {
			return "light"
		}
	}
	if strings.Contains(strings.ToLower(os.Getenv("GTK_THEME")), "dark") {
		return "dark"
	}
	return "dark"
}

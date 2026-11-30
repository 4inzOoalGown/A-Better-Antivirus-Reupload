package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// prefsFile: in the app's admin-only folder. Only the full view (an
// administrator) writes it; the locked view reads it if it may.
func prefsFile() string { return filepath.Join(paths.AppDir(), "prefs.json") }

// systemLanguages are the person's Windows display languages, most
// preferred first ("es-ES", "en-US").
func systemLanguages() []string {
	l, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil {
		return nil
	}
	return l
}

// systemTheme is "light" when Windows' apps are set to light, else "dark".
// The page follows the system itself (prefers-color-scheme); this is only
// for the window's colour before the page is drawn.
func systemTheme() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return "dark"
	}
	defer k.Close()
	if v, _, err := k.GetIntegerValue("AppsUseLightTheme"); err == nil && v == 1 {
		return "light"
	}
	return "dark"
}

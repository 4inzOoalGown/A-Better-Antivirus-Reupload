package install

import (
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

//go:embed appicon.png
var appIcon []byte

// appSources: where an app to install may be: next to this aba (a tarball
// unpacked by root, a test machine) and where the .deb and .rpm put it.
func appSources(self string) []string {
	return []string{filepath.Join(filepath.Dir(self), paths.AppExe), paths.PackagedApp()}
}

func appWhere() string { return "in your applications as \"ABA\"" }

// InstallApp puts the app program at src in place with its launcher entry.
// Whoever calls it has checked src (a root-only place, or the release's
// signed checksum list).
func InstallApp(src string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if fi.Size() > maxApp {
		return errors.New(src + " is too big to be the ABA app")
	}
	if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
		return err
	}
	if err := CopyFile(src, paths.InstalledApp()); err != nil {
		return err
	}
	os.Chmod(paths.InstalledApp(), 0o755)
	if _, err := LabelProgramFiles(); err != nil {
		return err
	}
	return appInPlace()
}

// desktopEntry is the app in the desktop's list of applications. It asks
// for an administrator's password as it opens (--elevate), as the Start
// menu's ABA asks Windows for administrator rights.
func desktopEntry() string {
	return "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=ABA\n" +
		"GenericName=A Better Antivirus\n" +
		"Comment=Whether you're protected, and anything ABA caught\n" +
		"Exec=" + paths.InstalledApp() + " --elevate\n" +
		"TryExec=" + paths.InstalledApp() + "\n" +
		"Icon=aba\n" +
		"Terminal=false\n" +
		"Categories=System;Security;\n" +
		"Keywords=antivirus;security;stealer;\n" +
		"StartupWMClass=aba-app\n"
}

// grantProgram is paths.AppGrantProgram: it takes no arguments and does one
// thing, ask the service for a ticket for the person pkexec says asked.
func grantProgram() string {
	return "#!/bin/sh\n" +
		"# The ABA app runs this through pkexec (an administrator's password) to get\n" +
		"# its full view: a one-time ticket from ABA's service for the person who asked.\n" +
		"exec " + paths.InstalledCLI() + " app grant\n"
}

// polkitPolicy names the app's grant program for pkexec, so its password
// prompt says "A Better Antivirus needs an administrator's password"
// instead of "…to run /usr/local/lib/file-access-monitor/aba-grant as the
// super user". Only that program: pkexec running aba itself, with any
// arguments, gets polkit's own words. Administrators only, every time.
func polkitPolicy() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>A Better Antivirus</vendor>
  <vendor_url>https://github.com/vulnix0x4/a-better-antivirus</vendor_url>
  <icon_name>aba</icon_name>
  <action id="com.fileaccessmonitor.aba">
    <description>Open ABA</description>
    <message>A Better Antivirus needs an administrator's password to open.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">` + paths.AppGrantProgram() + `</annotate>
  </action>
</policyconfig>
`
}

// appInPlace writes the launcher entry, the icon and the polkit action
// (root's, 0644) and tells the desktop.
func appInPlace() error {
	files := []struct {
		path string
		data []byte
	}{{paths.AppIcon(), appIcon}, {paths.AppDesktopEntry(), []byte(desktopEntry())}, {paths.AppGrantProgram(), []byte(grantProgram())}}
	if fi, err := os.Stat(filepath.Dir(paths.PolkitAction())); err == nil && fi.IsDir() {
		files = append(files, struct {
			path string
			data []byte
		}{paths.PolkitAction(), []byte(polkitPolicy())})
	}
	wroteGrant := false
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if b, err := os.ReadFile(f.path); err == nil && string(b) == string(f.data) {
			continue
		}
		wroteGrant = wroteGrant || f.path == paths.AppGrantProgram()
		tmp := f.path + ".new"
		os.Remove(tmp)
		if err := os.WriteFile(tmp, f.data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, f.path); err != nil {
			return err
		}
	}
	if err := os.Chmod(paths.AppGrantProgram(), 0o755); err != nil {
		return err
	}
	if wroteGrant {
		if _, err := LabelProgramFiles(); err != nil { // SELinux: a program, like aba
			return err
		}
	}
	refreshDesktop()
	return nil
}

func refreshDesktop() {
	if p, err := exec.LookPath("update-desktop-database"); err == nil {
		exec.Command(p, "-q", filepath.Dir(paths.AppDesktopEntry())).Run()
	}
	if p, err := exec.LookPath("gtk-update-icon-cache"); err == nil {
		exec.Command(p, "-q", "-t", "-f", "/usr/local/share/icons/hicolor").Run()
	}
}

// removeApp takes the app away: the program (with the program folder, on
// uninstall), its launcher entry and icon, and what WebKit kept for it in
// the protected person's home.
func removeApp() error {
	closeApps()
	var errs []error
	for _, p := range []string{paths.InstalledApp(), paths.AppGrantProgram(), paths.AppDesktopEntry(), paths.AppIcon(), paths.PolkitAction()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	refreshDesktop()
	if cfg, err := config.LoadConfig(); err == nil {
		errs = append(errs, removeAppData(cfg.User.Profile, ".local/share/aba-app", ".cache/aba-app"))
	}
	return errors.Join(errs...)
}

// removeAppData removes what the app's WebKit kept in home (rel are inside
// it). Through os.Root: nothing the person put there leads root out of
// their home.
func removeAppData(home string, rel ...string) error {
	if home == "" || !filepath.IsAbs(home) || home == "/" {
		return nil
	}
	r, err := os.OpenRoot(home)
	if err != nil {
		return nil
	}
	defer r.Close()
	var errs []error
	for _, p := range rel {
		if strings.Contains(p, "..") {
			continue
		}
		if err := r.RemoveAll(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

package appapi

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

func init() {
	machineDirs = func() []string {
		v := sysenv.Machine()
		return []string{v.SystemRoot, v.ProgramData, v.ProgramFiles, v.ProgramFilesX86, paths.InstallDir(), paths.DataDir()}
	}
}

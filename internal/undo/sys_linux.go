package undo

import (
	"errors"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Linux: not available (docs/ransomware-undo.md): ABA's ransomware rule
// doesn't work here (fanotify doesn't say an open was for writing), and most
// home folders are on ext4, which has no snapshots.
var errLinux = errors.New("ransomware undo isn't available on Linux: ABA can't tell ransomware's writes apart here, and most Linux disks (ext4) keep no snapshots")

type sysLinux struct{}

// Sys is this system's copies.
func Sys() System { return sysLinux{} }

func (sysLinux) Supported() error                                 { return errLinux }
func (sysLinux) VolumeOf(string) (string, error)                  { return "", errLinux }
func (sysLinux) Create(string) (Copy, error)                      { return Copy{}, errLinux }
func (sysLinux) List(string) ([]Copy, error)                      { return nil, errLinux }
func (sysLinux) Delete(Copy) error                                { return errLinux }
func (sysLinux) Gone(Copy) bool                                   { return false }
func (sysLinux) Open(Copy) (Reader, error)                        { return nil, errLinux }
func (sysLinux) Space(string) (Space, error)                      { return Space{}, errLinux }
func (sysLinux) Limit(string, int64) (*config.UndoStorage, error) { return nil, errLinux }
func (sysLinux) Unlimit(config.UndoStorage) error                 { return errLinux }

// ServiceProblem: nothing the system needs is switched off ("").
func ServiceProblem() string { return "" }

// DiskName is how people know a disk.
func DiskName(v string) string { return v }

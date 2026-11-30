package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A cloud sync root made with Windows' own cloud files API (what OneDrive
// uses): a folder placeholder, a file written inside it (on this PC), and
// a file placeholder whose contents aren't here.
var (
	cldapi              = windows.NewLazySystemDLL("cldapi.dll")
	cfRegisterSyncRoot   = cldapi.NewProc("CfRegisterSyncRoot")
	cfUnregisterSyncRoot = cldapi.NewProc("CfUnregisterSyncRoot")
	cfCreatePlaceholders = cldapi.NewProc("CfCreatePlaceholders")
)

type cfSyncRegistration struct {
	StructSize             uint32
	ProviderName           *uint16
	ProviderVersion        *uint16
	SyncRootIdentity       unsafe.Pointer
	SyncRootIdentityLength uint32
	FileIdentity           unsafe.Pointer
	FileIdentityLength     uint32
	ProviderID             windows.GUID
}

type cfSyncPolicies struct {
	StructSize                             uint32
	HydrationPrimary, HydrationModifier     uint16
	PopulationPrimary, PopulationModifier   uint16
	InSync, HardLink, PlaceholderManagement uint32
}

type cfPlaceholderCreateInfo struct {
	RelativeFileName                         *uint16
	Creation, LastAccess, LastWrite, Change int64
	FileAttributes                           uint32
	_                                        uint32
	FileSize                                 int64
	FileIdentity                             unsafe.Pointer
	FileIdentityLength                       uint32
	Flags                                    uint32
	Result                                   int32
	_                                        uint32
	CreateUsn                                int64
}

func TestCloudFolders(t *testing.T) {
	if cfRegisterSyncRoot.Find() != nil {
		t.Skip("no cloud files API")
	}
	root := filepath.Join(t.TempDir(), "SyncRoot")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	rootW, _ := windows.UTF16PtrFromString(root)
	name, _ := windows.UTF16PtrFromString("ABA test")
	ver, _ := windows.UTF16PtrFromString("1")
	ident := []byte("aba")
	reg := cfSyncRegistration{StructSize: uint32(unsafe.Sizeof(cfSyncRegistration{})), ProviderName: name, ProviderVersion: ver,
		SyncRootIdentity: unsafe.Pointer(&ident[0]), SyncRootIdentityLength: 3,
		ProviderID: windows.GUID{Data1: 0xab4ab4ab, Data2: 1, Data3: 2, Data4: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}}
	pol := cfSyncPolicies{StructSize: uint32(unsafe.Sizeof(cfSyncPolicies{})), HydrationPrimary: 2, PopulationPrimary: 3}
	if hr, _, _ := cfRegisterSyncRoot.Call(uintptr(unsafe.Pointer(rootW)), uintptr(unsafe.Pointer(&reg)), uintptr(unsafe.Pointer(&pol)), 0); hr != 0 {
		t.Skipf("couldn't register a sync root: %#x", hr)
	}
	defer cfUnregisterSyncRoot.Call(uintptr(unsafe.Pointer(rootW)))

	place := func(base, rel string, dir bool, size int64) {
		t.Helper()
		b, _ := windows.UTF16PtrFromString(base)
		r, _ := windows.UTF16PtrFromString(rel)
		info := cfPlaceholderCreateInfo{RelativeFileName: r, FileIdentity: unsafe.Pointer(&ident[0]), FileIdentityLength: 3, Flags: 0x2, FileSize: size}
		info.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
		if dir {
			info.FileAttributes, info.Flags = windows.FILE_ATTRIBUTE_DIRECTORY, 0x1|0x2
		}
		var done uint32
		if hr, _, _ := cfCreatePlaceholders.Call(uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(&info)), 1, 0, uintptr(unsafe.Pointer(&done))); hr != 0 || info.Result != 0 {
			t.Skipf("couldn't make the placeholder %s: %#x %#x", rel, hr, uint32(info.Result))
		}
	}
	place(root, "Desktop", true, 0)
	desk := filepath.Join(root, "Desktop")
	t.Logf("folder placeholder tag %#x", func() uint32 {
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(desk), windows.FILE_READ_ATTRIBUTES, 7, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return 0
		}
		defer windows.CloseHandle(h)
		return tagOf(h)
	}())
	// A file on this PC inside the cloud folder: looked at like any.
	here := filepath.Join(desk, "here.dll")
	if err := os.WriteFile(here, []byte("MZ here"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("MZ here"))
	if f := Look(here, Options{MaxHash: 1 << 20}); f.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("a file on this PC in a cloud folder: %+v", f)
	}
	// One whose contents are in the cloud: not read (that would download
	// it), but its identity is there (attributes only).
	place(desk, "away.dll", false, 4096)
	away := filepath.Join(desk, "away.dll")
	if f := Look(away, Options{MaxHash: 1 << 20}); f.Skip != SkipCloud || f.SHA256 != "" {
		t.Fatalf("a placeholder: %+v", f)
	}
	if id, ok := ID(away); !ok || id == "" {
		t.Fatal("a placeholder has no identity")
	}
	if _, size, _, skip := Stat(away); skip != "" || size != 4096 {
		t.Fatalf("Stat on a placeholder: %d %q", size, skip)
	}
}

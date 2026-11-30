package procinfo

import (
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// uppCurrentDir is where RTL_USER_PROCESS_PARAMETERS keeps CurrentDirectory
// (a CURDIR: its DosPath UNICODE_STRING first), x64 / arm64 layout.
const uppCurrentDir = 0x38

// CurrentDir is the folder a Windows process runs in (its current
// directory), read from its process parameters: what Windows resolves a
// relative path it was given against. "" when it can't be read. (For a
// 32-bit program that changed folders since it started, the folder it
// started in.)
func CurrentDir(pid uint32) string {
	h, err := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil || pbi.PebBaseAddress == nil {
		return ""
	}
	var params uintptr
	if err := readMem(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress))+pebProcessParameters, unsafe.Pointer(&params), unsafe.Sizeof(params)); err != nil || params == 0 {
		return ""
	}
	buf := make([]byte, uppSize)
	if err := readMem(h, params, unsafe.Pointer(&buf[0]), uintptr(len(buf))); err != nil {
		return ""
	}
	length := int(*(*uint16)(unsafe.Pointer(&buf[uppCurrentDir])))
	ptr := uintptr(le64(buf, uppCurrentDir+8))
	if length <= 0 || length > windows.MAX_LONG_PATH*2 || length%2 != 0 || ptr == 0 {
		return ""
	}
	if le32(buf, uppFlags)&uppNormalized == 0 {
		ptr += params
	}
	s := make([]uint16, length/2)
	if readMem(h, ptr, unsafe.Pointer(&s[0]), uintptr(length)) != nil {
		return ""
	}
	return windows.UTF16ToString(s)
}

// Limits on listing a process's modules: what it costs can't depend on
// what the process put in its memory.
const (
	maxModules = 1024
	maxRegions = 1 << 16
	modulesFor = 2 * time.Second
)

const memImage = 0x1000000 // MEM_IMAGE

// Modules lists the files mapped into pid as programs and DLLs, each once,
// named by Windows itself (the file behind each mapping), never by the
// process's own list of modules, which it can rewrite: what it says is
// loaded from \\server\share would make whoever looks at that file go there.
// A path on a local drive comes as C:\…; anything else (a network file, a
// device Windows can't put a drive letter to) keeps its device name
// (\Device\Mup\…), which nothing takes for a local path.
func Modules(pid uint32) ([]string, error) {
	h, err := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	dev := localDrives()
	until := time.Now().Add(modulesFor)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	seen := map[string]bool{}
	var out []string
	var mbi windows.MemoryBasicInformation
	addr := uintptr(0)
	for i := 0; i < maxRegions && len(out) < maxModules && time.Now().Before(until); i++ {
		if windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi)) != nil {
			break
		}
		if mbi.Type == memImage && mbi.BaseAddress == mbi.AllocationBase {
			n, _, _ := procGetMappedFileNameW.Call(uintptr(h), mbi.BaseAddress, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if n > 0 {
				p := localPath(windows.UTF16ToString(buf[:n]), dev)
				if k := strings.ToLower(p); !seen[k] {
					seen[k] = true
					out = append(out, p)
				}
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return out, nil
}

// localDrives maps each local drive's device (\Device\HarddiskVolume3) to
// its letter (C:), from the machine's own drive letters.
func localDrives() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		d := string(c) + ":"
		dp, _ := windows.UTF16PtrFromString(d)
		root, _ := windows.UTF16PtrFromString(d + `\`)
		switch windows.GetDriveType(root) {
		case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE:
		default:
			continue
		}
		if n, err := windows.QueryDosDevice(dp, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			out[strings.ToLower(windows.UTF16ToString(buf))] = d
		}
	}
	return out
}

// localPath turns a device path into a drive path where dev knows the
// device; otherwise it stays the device path.
func localPath(nt string, dev map[string]string) string {
	low := strings.ToLower(nt)
	for d, letter := range dev {
		if strings.HasPrefix(low, d+`\`) {
			return letter + nt[len(d):]
		}
	}
	return nt
}

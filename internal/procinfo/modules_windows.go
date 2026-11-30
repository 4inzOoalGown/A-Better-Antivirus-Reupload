package procinfo

import (
	"strings"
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

// maxModules is the most modules read from one process.
const maxModules = 4096

// Modules lists the files of the modules (the program and its DLLs)
// loaded in pid, in load order, each once.
func Modules(pid uint32) ([]string, error) {
	h, err := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	mods := make([]windows.Handle, 1024)
	var need uint32
	for {
		if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need, windows.LIST_MODULES_ALL); err != nil {
			return nil, err
		}
		n := int(need / uint32(unsafe.Sizeof(mods[0])))
		if n <= len(mods) || len(mods) >= maxModules {
			mods = mods[:min(n, len(mods))]
			break
		}
		mods = make([]windows.Handle, min(n+64, maxModules))
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	seen := map[string]bool{}
	var out []string
	for _, m := range mods {
		if windows.GetModuleFileNameEx(h, m, &buf[0], uint32(len(buf))) != nil {
			continue
		}
		p := windows.UTF16ToString(buf)
		if k := strings.ToLower(p); p != "" && !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	return out, nil
}

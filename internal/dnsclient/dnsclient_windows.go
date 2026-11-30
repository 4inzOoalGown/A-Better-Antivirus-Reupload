// Package dnsclient tells Windows' DNS Client service that its name rules
// changed (the miner trap's and NetShield's NRPT rules).
package dnsclient

import "golang.org/x/sys/windows"

var (
	dnsapi                    = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = dnsapi.NewProc("DnsFlushResolverCache")
	userenv                   = windows.NewLazySystemDLL("userenv.dll")
	procRefreshPolicyEx       = userenv.NewProc("RefreshPolicyEx")
)

// Refresh has the DNS Client service read its NRPT rules again (and the
// machine's Group Policy too when policy), and forget the answers it has
// cached: a change applies at once, not when they expire.
func Refresh(policy bool) {
	if scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		name, _ := windows.UTF16PtrFromString("Dnscache")
		if h, err := windows.OpenService(scm, name, windows.SERVICE_PAUSE_CONTINUE); err == nil {
			var st windows.SERVICE_STATUS
			windows.ControlService(h, windows.SERVICE_CONTROL_PARAMCHANGE, &st)
			windows.CloseServiceHandle(h)
		}
		windows.CloseServiceHandle(scm)
	}
	if policy && procRefreshPolicyEx.Find() == nil {
		procRefreshPolicyEx.Call(1, 1) // the machine's policy, RP_FORCE
	}
	if procDnsFlushResolverCache.Find() == nil {
		procDnsFlushResolverCache.Call()
	}
}

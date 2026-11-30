package netshield

// macOS: configd. A resolver for every name (a supplemental resolver whose
// match domain is empty, the same kind VPNs make) pointing at ABA's
// resolver; configd puts it first, before the network's own. Names under a
// VPN's or a network's own domains (split DNS, /etc/resolver files) are a
// longer match and still go straight to their servers.
//
// Failing open: the setting is a temporary key in configd's dynamic store,
// held by a small guard process (`service netshield-guard`, ABA's own
// program) through a session of the system's scutil. configd removes a
// temporary key the moment the session that made it ends, however it ended,
// and it's never written to disk (gone at every restart). The guard ends
// the session:
//
//   - when the service is gone: its pipe from the service closes (killed,
//     crashed, stopped by launchd, updated, uninstalled);
//   - when ABA's resolver stops answering (a service that hangs, or is
//     stopped with SIGSTOP): three missed questions, one a second;
//   - when it's asked to (`aba netshield off`, the service stopping).
//
// And the service kills a guard that stops telling it it's alive, and
// starts a fresh one. Killing the guard ends its scutil's session too.
//
// The listener needs ABA's address on the loopback interface, which macOS
// doesn't have by itself (only 127.0.0.1): PrepareAddr adds it as an alias
// before the listener starts, ReleaseAddr takes it off after.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func init() {
	// What can answer instead of it on a Mac (none of them can be read from
	// configd's settings): an encrypted DNS setting from a configuration
	// profile or a DNS app (NetworkExtension), or iCloud Private Relay.
	CheckFailed = "lookups through the system didn't reach it: an encrypted DNS setting (a configuration profile or a DNS app) or iCloud Private Relay may be answering them instead (see the service log)"
}

// macSays is what a list's description says on a Mac, where there's no
// Defender (the catalog's own text is the app's, on Windows).
var macSays = map[string]string{
	"malware": "Sites that spread malware, steal logins, or run scams and fake shops, for every app on the Mac, not only browsers.",
}

const (
	scutilPath   = "/usr/sbin/scutil"
	ifconfigPath = "/sbin/ifconfig"
)

// Supported reports whether NetShield works on this system.
func Supported() bool { return Unsupported() == "" }

// Unsupported says why it doesn't ("" when it does).
func Unsupported() string {
	if _, err := os.Stat(scutilPath); err != nil {
		return "NetShield needs macOS's scutil, which isn't on this Mac"
	}
	return ""
}

// toolTimeout is how long a system tool (scutil, ifconfig, dscacheutil) may
// take: a configd that hangs must never hang the service with it.
const toolTimeout = 5 * time.Second

// tool runs a system tool with toolTimeout (stdin: in), and its output.
func tool(in string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.WaitDelay = time.Second
	if in != "" {
		c.Stdin = strings.NewReader(in)
	}
	return c.Output()
}

// scutil --dns, read at most once a second (Discover and Conflict ask in
// the same moment).
var dnsRead struct {
	sync.Mutex
	at  time.Time
	rs  []macResolver
	err error
}

func scutilDNS() ([]macResolver, error) {
	dnsRead.Lock()
	defer dnsRead.Unlock()
	if !dnsRead.at.IsZero() && time.Since(dnsRead.at) < time.Second {
		return dnsRead.rs, dnsRead.err
	}
	out, err := tool("", scutilPath, "--dns")
	dnsRead.at, dnsRead.rs, dnsRead.err = time.Now(), nil, nil
	if err != nil {
		dnsRead.err = fmt.Errorf("scutil --dns: %w", err)
	} else {
		dnsRead.rs = parseScutilDNS(string(out))
	}
	return dnsRead.rs, dnsRead.err
}

// scutilDNSNow reads it again, whatever the last read was.
func scutilDNSNow() ([]macResolver, error) {
	dnsRead.Lock()
	dnsRead.at = time.Time{}
	dnsRead.Unlock()
	return scutilDNS()
}

// Conflict says why NetShield must stand back now ("" when it needn't).
func Conflict() string {
	rs, err := scutilDNS()
	if err != nil {
		return ""
	}
	return macConflict(rs)
}

// Discover reads where lookups go without NetShield (macUpstreams).
func Discover() (Upstreams, error) {
	rs, err := scutilDNS()
	if err != nil {
		return Upstreams{}, err
	}
	return macUpstreams(rs), nil
}

// guardProc is one guard the service started.
type guardProc struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	done chan struct{} // closed when it has ended
	why  string        // why it ended (written before done closes)
	beat atomic.Int64  // when it last said it's alive: monoNow()
}

var guard struct {
	sync.Mutex
	cur *guardProc
}

// monoNow is the time since the service started, on the monotonic clock: a
// change of the wall clock (or the time it jumps after the Mac slept) never
// makes a guard look silent, or a silent one look alive.
var monoStart = time.Now()

func monoNow() int64 { return int64(time.Since(monoStart)) }

func (g *guardProc) silentFor() time.Duration { return time.Duration(monoNow() - g.beat.Load()) }

func (g *guardProc) ended() bool {
	select {
	case <-g.done:
		return true
	default:
		return false
	}
}

// guardStale is how long a guard may stay silent before the service kills it.
const guardStale = 6 * time.Second

// Engage starts the guard (or keeps the one running), which switches
// NetShield in. It returns once configd has the resolver.
func Engage(fallback []netip.Addr) (bool, error) {
	guard.Lock()
	defer guard.Unlock()
	if g := guard.cur; g != nil {
		if g.ended() {
			guard.cur = nil
		} else {
			if g.silentFor() < guardStale {
				return false, nil
			}
			GuardLog("netshield: its guard stopped answering; starting a new one")
			stopGuardLocked(0)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	cmd := exec.Command(exe, "service", "netshield-guard")
	// Its own process group: a signal sent to the service's group doesn't
	// stop it too (a stopped guard can't take the setting out).
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return false, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	last := &lastLine{}
	cmd.Stderr = last
	if err := cmd.Start(); err != nil {
		return false, err
	}
	g := &guardProc{cmd: cmd, in: in, done: make(chan struct{})}
	g.beat.Store(monoNow())
	guard.cur = g
	ready := make(chan struct{}, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			switch sc.Text() {
			case "ready":
				g.beat.Store(monoNow())
				select {
				case ready <- struct{}{}:
				default:
				}
			case "ok":
				g.beat.Store(monoNow())
			}
		}
	}()
	go func() {
		cmd.Wait()
		why := last.String()
		if why == "" {
			why = "its guard ended (" + cmd.ProcessState.String() + ")"
		}
		g.why = why
		close(g.done)
	}()
	select {
	case <-ready:
		return true, nil
	case <-g.done:
		guard.cur = nil
		return false, errors.New(g.why)
	case <-time.After(8 * time.Second):
		stopGuardLocked(0)
		return false, errors.New("its guard didn't switch it in")
	}
}

// stopGuardLocked ends the guard: asked to (wait > 0: for that long), then
// killed. Killing it ends its scutil session too (its pipe closes), and
// configd takes the setting out.
func stopGuardLocked(wait time.Duration) bool {
	g := guard.cur
	if g == nil {
		return false
	}
	guard.cur = nil
	if wait > 0 {
		io.WriteString(g.in, "quit\n")
		g.in.Close()
		select {
		case <-g.done:
			return true
		case <-time.After(wait):
		}
	}
	g.cmd.Process.Kill()
	select {
	case <-g.done:
	case <-time.After(2 * time.Second):
	}
	return true
}

// Lost says why the guard ended by itself since it switched NetShield in
// ("" when it didn't): the setting is gone, and the service puts it back.
func Lost() string {
	guard.Lock()
	defer guard.Unlock()
	g := guard.cur
	if g == nil {
		return ""
	}
	if g.ended() {
		guard.cur = nil
		return g.why
	}
	if g.silentFor() > guardStale {
		stopGuardLocked(0)
		return "its guard stopped answering"
	}
	return ""
}

// Disengage takes it out: the guard ends, and the key goes with it. The key
// is also removed itself (another process's guard: `aba netshield off`
// while the service runs, uninstall).
func Disengage() (bool, error) {
	guard.Lock()
	removed := stopGuardLocked(2 * time.Second)
	guard.Unlock()
	if keyHeld() {
		removed = true
		scutilRun("remove " + MacKey + "\n")
		if keyHeld() {
			return true, errors.New("configd still has NetShield's resolver")
		}
	}
	if removed {
		flushCache()
	}
	return removed, nil
}

// flushCache empties the system's DNS cache (blocked names' "nowhere"
// answers would otherwise stay up to a minute), as Apple says to.
func flushCache() {
	tool("", "/usr/bin/dscacheutil", "-flushcache")
	tool("", "/usr/bin/killall", "-HUP", "mDNSResponder")
}

func scutilRun(script string) (string, error) {
	out, err := tool(script, scutilPath)
	return string(out), err
}

// keyHeld reports whether configd has NetShield's key.
func keyHeld() bool {
	out, err := scutilRun("show " + MacKey + "\n")
	return err == nil && strings.Contains(out, "0 : "+Addr)
}

// Engaged reports whether NetShield's resolver is in configd's settings.
func Engaged() (bool, string) {
	if !keyHeld() {
		return false, ""
	}
	return true, Addr
}

// FailOpenGuard says what keeps lookups working if ABA's service dies.
func FailOpenGuard() string {
	return "its DNS setting is a temporary one that macOS removes the moment ABA's guard process ends, and the guard ends when the service stops or dies or its resolver stops answering for about 5 seconds (never written to disk: gone at every restart)"
}

// RunGuard is the guard process (`service netshield-guard`, started by the
// service): it holds NetShield's key in a scutil session for as long as the
// service is there and its resolver answers.
func RunGuard() error {
	if os.Geteuid() != 0 {
		return errors.New("the guard needs root")
	}
	// A key left by anyone else is replaced: removed first (its own
	// session's answer is ignored), then added by this session.
	scutilRun("remove " + MacKey + "\n")
	sc := exec.Command(scutilPath)
	sIn, err := sc.StdinPipe()
	if err != nil {
		return err
	}
	sOut, err := sc.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sc.Start(); err != nil {
		return err
	}
	end := func() {
		sIn.Close()
		done := make(chan struct{})
		go func() { sc.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			sc.Process.Kill()
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	go func() {
		<-sig
		end()
		fmt.Fprintln(os.Stderr, "netshield guard: stopped by a signal")
		os.Exit(1)
	}()
	probe := func() error { return Probe(Addr+":53", time.Second) }
	inUse := func() bool {
		rs, err := scutilDNSNow()
		return err == nil && macHolds(rs)
	}
	why, err := guardLoop(sIn, sOut, os.Stdin, os.Stdout, probe, inUse, time.Second, 3)
	end()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netshield guard: "+err.Error())
		return err
	}
	fmt.Fprintln(os.Stderr, "netshield guard: "+why)
	return nil
}

// lastLine keeps the last line written to it (the guard's stderr) and
// hands every line to GuardLog.
type lastLine struct {
	mu   sync.Mutex
	buf  []byte
	last string
}

func (l *lastLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := strings.IndexByte(string(l.buf), '\n')
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(l.buf[:i]))
		l.buf = l.buf[i+1:]
		if line != "" {
			l.last = line
			GuardLog("%s", line)
		}
	}
	if len(l.buf) > 4096 {
		l.buf = l.buf[:0]
	}
	return len(p), nil
}

func (l *lastLine) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// PrepareAddr puts a (ABA's address) on the loopback interface, for the
// listener. 127.0.0.1 is there already.
func PrepareAddr(a netip.Addr) error {
	if !a.Is4() || !a.IsLoopback() || a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || onLoopback(a) {
		return nil
	}
	if out, err := ifconfig("lo0", "alias", a.String(), "netmask", "255.255.255.255"); err != nil {
		return fmt.Errorf("adding %s to the loopback interface: %s", a, out)
	}
	return nil
}

func ifconfig(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, ifconfigPath, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return err.Error(), err
	}
	return strings.TrimSpace(string(out)), err
}

// ReleaseAddr takes it off again (removed: it was there).
func ReleaseAddr(a netip.Addr) (removed bool, err error) {
	if !a.Is4() || !a.IsLoopback() || a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || !onLoopback(a) {
		return false, nil
	}
	if out, err := ifconfig("lo0", "-alias", a.String()); err != nil {
		return false, fmt.Errorf("taking %s off the loopback interface: %s", a, out)
	}
	return true, nil
}

func onLoopback(a netip.Addr) bool {
	ifc, err := net.InterfaceByName("lo0")
	if err != nil {
		return false
	}
	addrs, _ := ifc.Addrs()
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}

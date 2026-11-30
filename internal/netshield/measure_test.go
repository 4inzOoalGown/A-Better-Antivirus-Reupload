package netshield

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"
)

// TestMeasure fetches every list for real (NETSHIELD_MEASURE=1: it needs the
// internet), checks each passes ABA's checks as it is today, and measures
// what all of them switched on cost: memory, build time, lookup time, and
// the time a question takes through the resolver against asking the server
// directly. The numbers go in docs/netshield.md.
func TestMeasure(t *testing.T) {
	if os.Getenv("NETSHIELD_MEASURE") == "" {
		t.Skip("set NETSHIELD_MEASURE=1 (downloads every list)")
	}
	dir := t.TempDir()
	old := Dir
	Dir = func() string { return dir }
	defer func() { Dir = old }()
	var all []string
	for _, c := range Categories {
		all = append(all, c.ID)
	}
	ctx := context.Background()
	t0 := time.Now()
	if _, err := Update(ctx, all, true, t.Logf); err != nil {
		t.Fatalf("a list was refused or couldn't be fetched: %v", err)
	}
	t.Logf("fetched every list in %v", time.Since(t0).Round(time.Millisecond))
	ix := LoadIndex()
	total := 0
	for _, s := range Sources(all) {
		st := ix.Sources[s.ID]
		total += st.Count
		fi, _ := os.Stat(filepath.Join(dir, "lists", s.ID+".bin"))
		t.Logf("  %-34s %8d names  %6.1f MB on disk  %s", s.Name, st.Count, float64(fi.Size())/1e6, st.Version)
	}

	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	t1 := time.Now()
	s, missing := LoadSet(all)
	build := time.Since(t1)
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if len(missing) > 0 {
		t.Fatalf("missing %v", missing)
	}
	t.Logf("set: %d distinct names of %d listed; built in %v; heap +%.1f MB (set itself %.1f MB)", s.Len(), total, build.Round(time.Millisecond),
		float64(int64(m1.HeapAlloc)-int64(m0.HeapAlloc))/1e6, float64(s.Bytes())/1e6)

	names := []string{"www.google.com", "a.b.c.d.example.co.uk", "stats.g.doubleclick.net", "github.com", "cdn.jsdelivr.net", "x.y.z.w.v.u.t.s.r.example.com"}
	const n = 200000
	t2 := time.Now()
	for i := 0; i < n; i++ {
		s.Lookup(names[i%len(names)])
	}
	t.Logf("lookup: %.2f µs per name (names of 2-10 labels)", float64(time.Since(t2).Microseconds())/n)
	if c, _ := s.Lookup("stats.g.doubleclick.net"); c == 0 {
		t.Error("doubleclick isn't blocked by any list")
	}

	// A question through the resolver vs straight to the server: the
	// difference is what NetShield adds to every lookup.
	up, _ := fakeUpstream(t, netip.MustParseAddr("10.0.0.1"), 0)
	r := NewResolver(netip.MustParseAddr("127.0.0.1"))
	r.SetSet(s)
	r.SetOn(true)
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{up}})
	srv := &Server{Addr: netip.MustParseAddr("127.0.0.1"), Handle: r.Handle}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	rtt := func(to netip.AddrPort, name string) time.Duration {
		c, err := net.Dial("udp", to.String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1500)
		t0 := time.Now()
		c.Write(query(1, name, typeA))
		if _, err := c.Read(buf); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}
	median := func(f func(i int) time.Duration) time.Duration {
		var ds []time.Duration
		for i := 0; i < 2000; i++ {
			ds = append(ds, f(i))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[len(ds)/2]
	}
	direct := median(func(i int) time.Duration { return rtt(up, fmt.Sprintf("n%d.example.com", i)) })
	via := median(func(i int) time.Duration { return rtt(srv.AddrPort(), fmt.Sprintf("n%d.example.com", i)) })
	blocked := median(func(i int) time.Duration { return rtt(srv.AddrPort(), "stats.g.doubleclick.net") })
	t.Logf("median round trip: straight to the server %v, through NetShield %v (adds %v), a blocked name %v",
		direct.Round(time.Microsecond), via.Round(time.Microsecond), (via - direct).Round(time.Microsecond), blocked.Round(time.Microsecond))
}

package netshield

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Server is the DNS listener on Addr port 53 (UDP and TCP), shared by
// NetShield and the miner trap: Handle decides every answer.
type Server struct {
	Addr   netip.Addr
	Port   int // 53; 0 picks a free one (tests)
	Handle func(ctx context.Context, m []byte, tcp bool) []byte
	Logf   func(format string, a ...any)

	mu      sync.Mutex
	udp     net.PacketConn
	tcp     net.Listener
	at      netip.AddrPort
	ctx     context.Context
	cancel  context.CancelFunc
	conns   sync.WaitGroup
	running bool
}

// maxInFlight is how many questions are worked on at once; more wait.
const maxInFlight = 256

// Start opens the listeners. UDP is a must; TCP (which a resolver falls
// back to for long answers) is opened if it can be.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}
	host := s.Addr.String()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	at := netip.MustParseAddrPort(pc.LocalAddr().String())
	l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(int(at.Port()))))
	if err != nil && s.Logf != nil {
		s.Logf("netshield: no DNS over TCP (%v); UDP only", err)
	}
	s.udp, s.tcp, s.at, s.running = pc, l, at, true
	s.ctx, s.cancel = context.WithCancel(context.Background())
	sem := make(chan struct{}, maxInFlight)
	go s.serveUDP(s.ctx, pc, sem)
	if l != nil {
		go s.serveTCP(s.ctx, l, sem)
	}
	return nil
}

// AddrPort is where it listens (invalid when it doesn't).
func (s *Server) AddrPort() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return netip.AddrPort{}
	}
	return s.at
}

// Running reports whether it listens.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Stop closes the listeners, and waits (a little) for the answers under way.
func (s *Server) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.cancel()
	s.udp.Close()
	if s.tcp != nil {
		s.tcp.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.conns.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn, sem chan struct{}) {
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Windows reports an earlier reply's "port unreachable" as a read
			// error (WSAECONNRESET): nothing's wrong with the listener.
			continue
		}
		sem <- struct{}{}
		s.conns.Add(1)
		go func(m []byte) {
			defer func() { <-sem; s.conns.Done(); recover() }()
			if resp := s.Handle(ctx, m, false); resp != nil {
				if len(resp) > 512 && !hasEDNS(m) {
					resp = truncate(resp)
				}
				pc.WriteTo(resp, from)
			}
		}(buf[:n])
	}
}

func (s *Server) serveTCP(ctx context.Context, l net.Listener, sem chan struct{}) {
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		s.conns.Add(1)
		go func() {
			defer func() { c.Close(); s.conns.Done(); recover() }()
			for i := 0; i < 32; i++ {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var n [2]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				m := make([]byte, binary.BigEndian.Uint16(n[:]))
				if _, err := io.ReadFull(c, m); err != nil {
					return
				}
				sem <- struct{}{}
				resp := s.Handle(ctx, m, true)
				<-sem
				if resp == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// hasEDNS: the query has an additional record (its OPT says how big an
// answer over UDP may be; the upstream server kept to it).
func hasEDNS(m []byte) bool { return len(m) >= 12 && binary.BigEndian.Uint16(m[10:]) > 0 }

// truncate cuts an answer too long for plain UDP down to its question, with
// TC set: the asker comes back over TCP.
func truncate(resp []byte) []byte {
	q, ok := parseReplyQuestion(resp)
	if !ok {
		return resp[:12]
	}
	out := append([]byte{}, resp[:q.End]...)
	out[2] |= 0x02 // TC
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

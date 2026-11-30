package netshield

import (
	"encoding/binary"
	"strings"
)

// The few DNS details the resolver needs: the question, and the replies it
// makes itself. Everything it doesn't answer it passes on byte for byte.

const (
	typeA    = 1
	typeAAAA = 28
	typeANY  = 255
	classIN  = 1

	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNotImp   = 4
	rcodeNXDomain = 3

	// blockedTTL: how long a blocked answer is kept. Short, so that an
	// "unblock this site" or a pause is felt within a minute even by
	// programs with caches of their own.
	blockedTTL = 60
)

// Question is a DNS message's (first) question.
type Question struct {
	ID    uint16
	Name  string // lower case, no final dot
	Type  uint16
	Class uint16
	End   int  // where the question section ends
	RD    bool // recursion desired
	EDNS  bool // the message has an additional record (an OPT, as a rule)
}

// ParseQuestion reads the header and the one question of a query. ok is
// false for a reply, a message that isn't a standard query with exactly one
// question, or a name that can't be read.
func ParseQuestion(m []byte) (q Question, ok bool) {
	if len(m) < 12 {
		return q, false
	}
	flags := binary.BigEndian.Uint16(m[2:])
	if flags&0x8000 != 0 || flags&0x7800 != 0 { // a reply, or not a QUERY
		return q, false
	}
	if binary.BigEndian.Uint16(m[4:]) != 1 {
		return q, false
	}
	q.ID = binary.BigEndian.Uint16(m)
	q.RD = flags&0x0100 != 0
	q.EDNS = binary.BigEndian.Uint16(m[10:]) > 0
	var b strings.Builder
	off := 12
	for {
		if off >= len(m) {
			return q, false
		}
		n := int(m[off])
		off++
		if n == 0 {
			break
		}
		if n > 63 || off+n > len(m) || b.Len()+n+1 > 254 {
			return q, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for _, c := range m[off : off+n] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
		off += n
	}
	if off+4 > len(m) {
		return q, false
	}
	q.Name = b.String()
	q.Type = binary.BigEndian.Uint16(m[off:])
	q.Class = binary.BigEndian.Uint16(m[off+2:])
	q.End = off + 4
	return q, true
}

// reply makes ABA's own answer to query m: rcode, and the address for an A
// or AAAA question (nil: no address, "NODATA").
func reply(m []byte, q Question, rcode uint16, addr []byte, ttl uint32) []byte {
	b := make([]byte, 12, q.End+16+len(addr))
	copy(b, m[:2])
	f := uint16(0x8000 | 0x0080 | rcode) // QR, RA
	if q.RD {
		f |= 0x0100
	}
	binary.BigEndian.PutUint16(b[2:], f)
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, m[12:q.End]...)
	if addr != nil {
		binary.BigEndian.PutUint16(b[6:], 1)
		rr := []byte{0xC0, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		t := uint16(typeA)
		if len(addr) == 16 {
			t = typeAAAA
		}
		binary.BigEndian.PutUint16(rr[2:], t)
		binary.BigEndian.PutUint16(rr[4:], classIN)
		binary.BigEndian.PutUint32(rr[6:], ttl)
		binary.BigEndian.PutUint16(rr[10:], uint16(len(addr)))
		b = append(append(b, rr...), addr...)
	} else if rcode == 0 || rcode == rcodeNXDomain {
		// A negative answer carries an SOA so it's cached for ttl (RFC 2308),
		// not retried at once: a made-up one for the name's own zone.
		binary.BigEndian.PutUint16(b[8:], 1)
		soa := []byte{0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(soa[6:], ttl)
		rdata := []byte{
			3, 'a', 'b', 'a', 0, // mname "aba."
			3, 'a', 'b', 'a', 0, // rname
		}
		for _, v := range []uint32{1, 3600, 600, 86400, ttl} {
			rdata = binary.BigEndian.AppendUint32(rdata, v)
		}
		binary.BigEndian.PutUint16(soa[10:], uint16(len(rdata)))
		b = append(append(b, soa...), rdata...)
	}
	return b
}

// sameQuestion reports whether reply r answers question q of the query
// sent (the name compared without regard to case).
func sameQuestion(r []byte, q Question) bool {
	rq, ok := parseReplyQuestion(r)
	return ok && rq.Name == q.Name && rq.Type == q.Type && rq.Class == q.Class
}

func parseReplyQuestion(r []byte) (Question, bool) {
	if len(r) < 12 || r[2]&0x80 == 0 {
		return Question{}, false
	}
	c := make([]byte, len(r))
	copy(c, r)
	c[2] &^= 0x80 // read it as a query
	c[2] &^= 0x78
	return ParseQuestion(c)
}

// Refuse is the answer to m when neither NetShield nor the miner trap is
// there to answer it (REFUSED: the asker moves on to its next server). nil
// when m isn't a question.
func Refuse(m []byte) []byte { return refuseWith(m, 5) }

// refuseWith answers m with rcode alone (with its question when it has one
// NetShield can read): NOTIMP instead for an opcode other than QUERY. nil
// for a reply or less than a header.
func refuseWith(m []byte, rcode uint16) []byte {
	if len(m) < 12 || m[2]&0x80 != 0 {
		return nil
	}
	if m[2]&0x78 != 0 {
		rcode = rcodeNotImp
	}
	if q, ok := ParseQuestion(m); ok {
		return reply(m, q, rcode, nil, 0)
	}
	b := append([]byte{}, m[:12]...)
	b[2] = 0x80 | b[2]&0x79 // QR, the opcode and RD as asked
	b[3] = byte(rcode)
	for i := 4; i < 12; i++ {
		b[i] = 0
	}
	return b
}

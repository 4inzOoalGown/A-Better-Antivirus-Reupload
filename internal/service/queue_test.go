package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Adding never waits, whatever the worker is doing; events come out in
// order; a flood past maxQueued is dropped and said.
func TestEventQueue(t *testing.T) {
	q := newEventQueue()
	done := make(chan struct{})
	defer close(done)
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if !q.push(&detect.Access{PID: uint32(i)}, nil) {
			t.Fatal("refused")
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("adding waited")
	}
	for i := 0; i < 1000; i++ {
		if oa := q.pop(done); oa == nil || oa.PID != uint32(i) {
			t.Fatalf("out of order at %d: %+v", i, oa)
		}
	}
	got := make(chan *detect.Access)
	go func() { got <- q.pop(done) }()
	time.Sleep(20 * time.Millisecond)
	q.push(&detect.Access{PID: 7}, nil)
	select {
	case oa := <-got:
		if oa.PID != 7 {
			t.Fatal("wrong event")
		}
	case <-time.After(time.Second):
		t.Fatal("a waiting worker wasn't woken")
	}
	said := 0
	for i := 0; i < maxQueued+5; i++ {
		q.push(&detect.Access{}, func(n int) { said += n })
	}
	if said == 0 {
		t.Fatal("a flood wasn't said")
	}
	stop := make(chan struct{})
	close(stop)
	empty := newEventQueue()
	if empty.pop(stop) != nil {
		t.Fatal("pop on a stopped, empty queue")
	}
}

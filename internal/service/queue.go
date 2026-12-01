package service

// The per-process work queues between the main loop and the workers. The
// main loop must never wait on a worker: one can be busy for up to a
// minute (a long signature check while a program is held frozen), and the
// loop also takes ABA's own control messages (reload, check now) and keeps
// the heartbeat. So a queue never blocks the one adding to it; events for
// one process still come out in the order they went in.

import (
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// maxQueued: past this many waiting events in one queue (a flood), more are
// dropped (and that's logged), rather than growing without end.
const maxQueued = 65536

type eventQueue struct {
	mu      sync.Mutex
	items   []*detect.Access
	wake    chan struct{}
	dropped int
	saidAt  time.Time
}

func newEventQueue() *eventQueue { return &eventQueue{wake: make(chan struct{}, 1)} }

// push adds oa without waiting; false (and dropped counted) when the queue
// is full. say is called (at most once a minute) with how many were dropped.
func (q *eventQueue) push(oa *detect.Access, say func(dropped int)) bool {
	q.mu.Lock()
	if len(q.items) >= maxQueued {
		q.dropped++
		n := q.dropped
		tell := time.Since(q.saidAt) > time.Minute
		if tell {
			q.saidAt, q.dropped = time.Now(), 0
		}
		q.mu.Unlock()
		if tell && say != nil {
			say(n)
		}
		return false
	}
	q.items = append(q.items, oa)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// pop takes the oldest event, waiting for one until done is closed (nil
// then).
func (q *eventQueue) pop(done <-chan struct{}) *detect.Access {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			oa := q.items[0]
			q.items[0] = nil
			q.items = q.items[1:]
			if len(q.items) == 0 {
				q.items = nil // (let the array go)
			}
			q.mu.Unlock()
			return oa
		}
		q.mu.Unlock()
		select {
		case <-q.wake:
		case <-done:
			return nil
		}
	}
}

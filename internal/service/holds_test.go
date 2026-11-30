package service

import (
	"sync"
	"testing"
	"time"
)

// A program's second bait open, while its first is being decided, waits for
// that decision and learns how it ended; once it's over, the next open is
// first again. Another program, or a new one that got the same number, isn't
// held behind it.
func TestOpenHoldsMakeOtherOpensWaitForTheFirst(t *testing.T) {
	var h openHolds
	stealer := holdKey{pid: 42, ct: 1000}
	first, _, end := h.begin(stealer)
	if !first || !h.pending(stealer) {
		t.Fatal("the first open should be first, and pending")
	}
	other, wait, _ := h.begin(stealer)
	if other {
		t.Fatal("a second open while the first is decided shouldn't be first")
	}
	for _, k := range []holdKey{{pid: 7, ct: 1000}, {pid: 42, ct: 2000}} {
		if f, _, e := h.begin(k); !f {
			t.Fatalf("%+v is held behind another program", k)
		} else {
			e(false)
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var got bool
	go func() {
		defer wg.Done()
		<-wait.done
		got = h.frozen(wait)
	}()
	select {
	case <-wait.done:
		t.Fatal("released before the first decision ended")
	case <-time.After(50 * time.Millisecond):
	}
	end(true)
	wg.Wait()
	if !got {
		t.Error("the held open should learn the program was frozen")
	}
	if h.pending(stealer) {
		t.Error("still pending after the decision")
	}
	if again, _, end2 := h.begin(stealer); !again {
		t.Error("after the decision, the next open is decided afresh")
	} else {
		end2(false)
	}
}

// Only opens a watcher reported while still paused may wait (Windows: the
// ones suspect marked, one mark per open).
func TestOpenHoldsHeldMarksAreUsedOnce(t *testing.T) {
	var h openHolds
	k := holdKey{pid: 42, ct: 1}
	if h.takeHeld(k) {
		t.Fatal("unmarked open counted as held")
	}
	h.markHeld(k)
	h.markHeld(k)
	if !h.takeHeld(k) || !h.takeHeld(k) || h.takeHeld(k) {
		t.Fatal("each mark should be used exactly once")
	}
}

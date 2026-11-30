package service

import (
	"sync"
	"testing"
	"time"
)

// A program's second bait open, while its first is being decided, waits for
// that decision and learns how it ended; once it's over, the next open is
// first again.
func TestOpenHoldsMakeOtherOpensWaitForTheFirst(t *testing.T) {
	var h openHolds
	first, _, end := h.begin(42)
	if !first {
		t.Fatal("the first open should be first")
	}
	other, wait, _ := h.begin(42)
	if other {
		t.Fatal("a second open while the first is decided shouldn't be first")
	}
	if first7, _, end7 := h.begin(7); !first7 {
		t.Fatal("another program isn't held")
	} else {
		end7(false)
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
	if again, _, end2 := h.begin(42); !again {
		t.Error("after the decision, the next open is decided afresh")
	} else {
		end2(false)
	}
}

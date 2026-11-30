package undo

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// memState is ABA's state in memory, for the parts of the package that read
// and write it; it can refuse to be read or written, as a file held by a
// scanner does.
type memState struct {
	st                 *config.State
	failLoad, failSave bool
}

func useMemState(t *testing.T, u *config.UndoState) *memState {
	t.Helper()
	m := &memState{st: config.NewState()}
	m.st.Undo = u
	clone := func(s *config.State) *config.State {
		b, _ := json.Marshal(s)
		c := config.NewState()
		json.Unmarshal(b, c)
		return c
	}
	l, up, w := loadState, updateState, retryWait
	loadState = func() (*config.State, error) {
		if m.failLoad {
			return nil, errors.New("held by a scanner")
		}
		return clone(m.st), nil
	}
	updateState = func(fn func(*config.State) error) error {
		if m.failLoad {
			return errors.New("held by a scanner")
		}
		s := clone(m.st)
		if err := fn(s); err != nil {
			return err
		}
		if m.failSave {
			return errors.New("can't write")
		}
		m.st = s
		return nil
	}
	retryWait = time.Millisecond
	t.Cleanup(func() { loadState, updateState, retryWait = l, up, w })
	return m
}

func (m *memState) storage() []config.UndoStorage {
	if m.st.Undo == nil {
		return nil
	}
	return m.st.Undo.Storage
}

// fakeSys is one volume's shadow storage; only Space and Resize are real.
type fakeSys struct {
	sp      Space
	resized []int64
	onSize  func(max int64) // called before a resize is done
	failSz  bool
}

func (f *fakeSys) Supported() error                { return nil }
func (f *fakeSys) VolumeOf(string) (string, error) { return "C", nil }
func (f *fakeSys) Create(string) (Copy, error)     { return Copy{}, errors.New("not here") }
func (f *fakeSys) List(string) ([]Copy, error)     { return nil, nil }
func (f *fakeSys) Delete(Copy) error               { return errors.New("not here") }
func (f *fakeSys) Gone(Copy) bool                  { return false }
func (f *fakeSys) Open(Copy) (Reader, error)       { return nil, errors.New("not here") }
func (f *fakeSys) Space(string) (Space, error)     { return f.sp, nil }
func (f *fakeSys) Evicted(time.Time) bool          { return false }
func (f *fakeSys) Resize(v string, max int64) error {
	if f.onSize != nil {
		f.onSize(max)
	}
	if f.failSz {
		return errors.New("Windows said no")
	}
	f.resized = append(f.resized, max)
	f.sp.Max = max
	return nil
}

const gb = int64(1) << 30

// ABA's state unreadable (a scanner holding it) for a check: the limit and
// the record are left exactly as they are. Taking it for a first look would
// record the limit ABA set as the person's own and raise it again.
func TestFitLimitStateUnreadable(t *testing.T) {
	rec := config.UndoStorage{Volume: "C", Before: 5 * gb, Set: 8 * gb}
	m := useMemState(t, &config.UndoState{Storage: []config.UndoStorage{rec}})
	sys := &fakeSys{sp: Space{Known: true, Total: 100 * gb, Used: gb, Max: 8 * gb}}
	m.failLoad = true
	for i := 0; i < 3; i++ { // (every 30 minutes, the service's check)
		if err := fitLimit(sys, "C", sys.sp, 3*gb, false); err == nil {
			t.Fatal("no error with the state unreadable")
		}
	}
	m.failLoad = false
	if len(sys.resized) != 0 || sys.sp.Max != 8*gb {
		t.Fatalf("resized %v with the state unreadable", sys.resized)
	}
	if s := m.storage(); len(s) != 1 || s[0] != rec {
		t.Fatalf("record changed: %+v", s)
	}
	// Readable again: nothing to do (8 = 5 + 3).
	if err := fitLimit(sys, "C", sys.sp, 3*gb, false); err != nil || len(sys.resized) != 0 {
		t.Fatalf("readable: %v, resized %v", err, sys.resized)
	}
}

// The record is saved (with what the limit was before ABA) before the limit
// changes; a record that can't be saved means no change; a change Windows
// refuses puts the record back.
func TestFitLimitSavesFirst(t *testing.T) {
	m := useMemState(t, nil)
	sys := &fakeSys{sp: Space{Known: true, Total: 100 * gb, Used: gb, Max: 5 * gb}}
	m.failSave = true
	if err := fitLimit(sys, "C", sys.sp, 3*gb, false); err == nil || len(sys.resized) != 0 {
		t.Fatalf("unsaved record, limit changed anyway: %v %v", err, sys.resized)
	}
	m.failSave = false
	sys.onSize = func(max int64) {
		if s := m.storage(); len(s) != 1 || s[0].Before != 5*gb || s[0].Set != max {
			t.Errorf("resized to %d before the record said so: %+v", max, s)
		}
	}
	if err := fitLimit(sys, "C", sys.sp, 3*gb, false); err != nil || sys.sp.Max != 8*gb {
		t.Fatalf("first look: %v, max %d", err, sys.sp.Max)
	}
	// The cap raised to 5%, Windows refuses: the record stays as it was.
	sys.onSize, sys.failSz = nil, true
	if err := fitLimit(sys, "C", sys.sp, 5*gb, false); err == nil {
		t.Fatal("refused resize: no error")
	}
	if s := m.storage(); len(s) != 1 || s[0].Set != 8*gb || s[0].Before != 5*gb || s[0].Theirs {
		t.Fatalf("record after a refused resize: %+v", s)
	}
}

// Undo turned off (the app, `aba undo off`, Setup's /UNDO=0) while ABA's
// copies are still there: the limit stays where ABA set it, or ABA's copies
// would push System Restore's points out. Once the last is gone, it goes
// back, if the copies left hold it with room to spare.
func TestOffKeepsTheLimitWhileABAsCopiesAreThere(t *testing.T) {
	m := useMemState(t, &config.UndoState{
		Copies:  []config.UndoCopy{{ID: "a", Volume: "C", Created: time.Now()}},
		Storage: []config.UndoStorage{{Volume: "C", Before: 5 * gb, Set: 8 * gb}}})
	sys := &fakeSys{sp: Space{Known: true, Total: 100 * gb, Used: 4*gb + 900<<20, Max: 8 * gb}}
	Off(sys)
	if len(sys.resized) != 0 || len(m.storage()) != 1 {
		t.Fatalf("off with ABA's copy there: resized %v, record %+v", sys.resized, m.storage())
	}
	PutLimitsBack(sys) // (the service, while undo is off)
	if len(sys.resized) != 0 {
		t.Fatalf("put back with ABA's copy there: %v", sys.resized)
	}
	// ABA's copy aged out; System Restore's hold 4.6 GB: too near 5 GB.
	m.st.Undo.Copies = nil
	sys.sp.Used = 46 * gb / 10
	PutLimitsBack(sys)
	if len(sys.resized) != 0 || len(m.storage()) != 1 {
		t.Fatalf("put back within the margin: %v", sys.resized)
	}
	sys.sp.Used = 4 * gb
	PutLimitsBack(sys)
	if len(sys.resized) != 1 || sys.sp.Max != 5*gb || len(m.storage()) != 0 {
		t.Fatalf("not put back: %v, record %+v", sys.resized, m.storage())
	}
}

func TestLimitBackMargin(t *testing.T) {
	rec := config.UndoStorage{Before: 5 * gb, Set: 8 * gb}
	sp := func(used int64) Space { return Space{Known: true, Total: 100 * gb, Used: used, Max: 8 * gb} }
	if ok, why := LimitBack(rec, sp(5*gb-gb/2)); !ok || why != nil {
		t.Fatal("half a percent free: back")
	}
	if ok, why := LimitBack(rec, sp(5*gb-gb/2+1)); ok || why != ErrStorageGrew {
		t.Fatal("within the margin: put back")
	}
}

// An unlimited maximum is larger than any target: lowering it to the cap
// waits for the copies to fit, like any other lowering.
func TestUnlimitedLoweredOnlyWhenTheCopiesFit(t *testing.T) {
	made := &config.UndoStorage{Created: true, Set: Unlimited}
	sp := func(used int64) Space { return Space{Known: true, Total: 100 * gb, Used: used, Max: Unlimited} }
	if _, ch, _ := FitLimit(made, sp(4*gb), 3*gb); ch {
		t.Fatal("unlimited lowered to 3% with 4% held")
	}
	if tg, ch, _ := FitLimit(made, sp(gb), 3*gb); !ch || tg != 3*gb {
		t.Fatalf("unlimited, 1%% held: %d %v", tg, ch)
	}
}

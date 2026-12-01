package main

import "testing"

func TestFitInWorkArea(t *testing.T) {
	type r struct{ x, y, w, h int }
	cases := []struct {
		name         string
		workX, workY int
		workW, workH int
		scale        float64 // the screen's scaling (DPI / 96)
		want         r
	}{
		// Big enough: 1440x900, centred in the work area.
		{"1920x1080 100%", 0, 0, 1920, 1032, 1, r{240, 66, 1440, 900}},
		// The window used to be 1300x820 at (-10,-34) here: its top bar
		// (minimise, close) off the screen, its bottom under the taskbar.
		{"1280x800 100%", 0, 0, 1280, 752, 1, r{21, 12, 1238, 727}},
		{"1366x768 100%", 0, 0, 1366, 728, 1, r{22, 4, 1321, 720}},
		// The usual laptop: 1920x1080 at 125%, 1536x864 at the page's scale.
		{"1920x1080 125%", 0, 0, 1920, 1020, 1.25, r{60, 17, 1800, 986}},
		// Shorter than the smallest size: from the top, never above it.
		{"1920x1080 150%", 0, 0, 1920, 1020, 1.5, r{32, 0, 1856, 1080}},
		// Narrower than the smallest size: from the left edge.
		{"1024x768 100%", 0, 0, 1024, 728, 1, r{0, 4, 1100, 720}},
		// A second screen, or a taskbar on the left or the top.
		{"taskbar on the left", 62, 0, 1858, 1080, 1, r{271, 90, 1440, 900}},
		{"second screen", -1280, 200, 1280, 760, 1, r{-1259, 212, 1238, 735}},
	}
	for _, c := range cases {
		px := func(v int) int { return int(float64(v) * c.scale) }
		x, y, w, h, ok := fitInWorkArea(c.workX, c.workY, c.workW, c.workH, px(1440), px(900), px(1100), px(720))
		if got := (r{x, y, w, h}); !ok || got != c.want {
			t.Errorf("%s: got %+v ok=%v, want %+v", c.name, got, ok, c.want)
		}
		if ok && (x < c.workX || y < c.workY) {
			t.Errorf("%s: top left (%d,%d) is outside the work area", c.name, x, y)
		}
	}
	if _, _, _, _, ok := fitInWorkArea(0, 0, 0, 0, 1440, 900, 1100, 720); ok {
		t.Error("no work area: ok")
	}
}

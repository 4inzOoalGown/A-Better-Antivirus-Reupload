package main

// fitInWorkArea places a window of the wanted size (in pixels) in a screen's
// work area (the screen less the taskbar), from its left, top, width and
// height: as large as wanted where that fits, smaller where it doesn't but
// never below the smallest size the page is made for, centred, and never
// above or left of the work area, so the window's own top bar (with its
// minimise and close buttons: the window has no frame) is always on screen.
// A screen smaller than the smallest size gets the window from its top left
// corner. ok is false when there's no work area to go by.
func fitInWorkArea(workX, workY, workW, workH, wantW, wantH, minW, minH int) (x, y, w, h int, ok bool) {
	if workW <= 0 || workH <= 0 || wantW <= 0 || wantH <= 0 {
		return 0, 0, 0, 0, false
	}
	// A little room around it, as there is around a 1440x900 window on a
	// big screen; none taken from the minimum.
	w = max(min(wantW, workW-workW/30), minW)
	h = max(min(wantH, workH-workH/30), minH)
	x = workX + max(0, (workW-w)/2)
	y = workY + max(0, (workH-h)/2)
	return x, y, w, h, true
}

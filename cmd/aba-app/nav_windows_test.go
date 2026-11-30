package main

import "testing"

func TestAllowedNavigation(t *testing.T) {
	for _, u := range []string{"http://wails.localhost/", "http://wails.localhost/index.html?x=1#y"} {
		if !allowedNavigation(u) {
			t.Errorf("%s blocked", u)
		}
	}
	for _, u := range []string{"https://wails.localhost/", "http://wails.localhost.evil.com/", "http://evil.com/?wails.localhost",
		"http://x@wails.localhost/", "http://wails.localhost:8080/", "file:///C:/Windows/win.ini", "about:blank", "data:text/html,x",
		"javascript:alert(1)", "https://example.com/", "", "wails.localhost", "blob:http://wails.localhost/abc"} {
		if allowedNavigation(u) {
			t.Errorf("%s allowed", u)
		}
	}
}

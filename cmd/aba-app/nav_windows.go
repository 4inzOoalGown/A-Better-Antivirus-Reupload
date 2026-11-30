package main

import "net/url"

// startOrigin is where Wails serves the page from inside WebView2 (requests
// to it are answered in-process; there's no socket).
const startOrigin = "http://wails.localhost"

// allowedNavigation reports whether the WebView may go to uri: only the
// app's own page. Everything else (the web, file:, data:, about:, other
// hosts) is cancelled, whoever asked.
func allowedNavigation(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	return u.Scheme == "http" && u.Host == "wails.localhost" && u.User == nil && u.Opaque == ""
}

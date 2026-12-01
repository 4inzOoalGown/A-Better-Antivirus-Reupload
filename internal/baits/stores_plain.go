//go:build !darwin

package baits

// chromiumSecrets are the files of a Chromium-family browser (Chrome, Edge,
// Brave…) that hold what stealers take, in every profile.
var chromiumSecrets = []string{
	"Local State", // the key that unlocks the passwords and cookies
	"*/Login Data", "*/Login Data For Account", "*/Ya Passman Data",
	"*/Cookies", "*/Network/Cookies",
	"*/Web Data", // saved cards and autofill
	"*/Local Extension Settings/" + metamaskID + "/*",
}

// firefoxSecrets are the same for Firefox, in every profile folder.
var firefoxSecrets = []string{"*/logins.json", "*/key4.db", "*/cookies.sqlite"}

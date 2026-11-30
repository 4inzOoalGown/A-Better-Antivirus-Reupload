package main

// (The minimum macOS comes from the build: MACOSX_DEPLOYMENT_TARGET, as
// for the CLI in scripts/release-macos.sh.)

// #cgo LDFLAGS: -framework Cocoa -framework WebKit -framework UniformTypeIdentifiers
import "C"

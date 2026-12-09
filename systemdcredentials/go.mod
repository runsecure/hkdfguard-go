module github.com/runsecure/hkdfguard-go/systemdcredentials

go 1.27.1

toolchain go1.27.3

require (
	github.com/runsecure/hkdfguard-go v0.9.1
	github.com/runsecure/hkdfguard-go/securefile v0.9.1
)

require golang.org/x/sys v0.49.0 // indirect

replace (
	github.com/runsecure/hkdfguard-go => ..
	github.com/runsecure/hkdfguard-go/securefile => ../securefile
)

module github.com/runsecure/hkdfguard-go/options/certificate

go 1.27.1

toolchain go1.27.5

require (
	github.com/runsecure/hkdfguard-go v0.9.2
	github.com/runsecure/hkdfguard-go/securefile v0.9.2
	golang.org/x/sys v0.51.0
)

replace github.com/runsecure/hkdfguard-go => ../..

replace github.com/runsecure/hkdfguard-go/securefile => ../../securefile

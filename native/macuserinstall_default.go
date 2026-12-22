//go:build !hkdfguard_macos_user_install

package nativev1

// macUserInstallAllowed is false in every ordinary build: the macOS per-user install is never
// loaded (see macpolicy.go, rule 1). Only the hkdfguard_macos_user_install build tag changes it.
const macUserInstallAllowed = false

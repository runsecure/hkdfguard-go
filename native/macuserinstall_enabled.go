//go:build hkdfguard_macos_user_install

package nativev1

// macUserInstallAllowed is true because this binary was built with the
// hkdfguard_macos_user_install tag: on macOS it also loads the per-user install, which anything
// running as the user can replace between its verification and its loading (see macpolicy.go,
// rule 1). For a developer's own machine; never build a production binary this way.
const macUserInstallAllowed = true

package dek

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
)

func intPtr(v int) *int { return &v }

func validOptions() Options {
	return Options{ServiceName: "com.example.orders", EphemeralKeys: []int{1}}
}

// requireInvalid asserts o fails validation naming every reason.
func requireInvalid(t *testing.T, o Options, reasons ...string) {
	t.Helper()
	err := o.Validate()
	if !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("Validate = %v, want ErrInvalidOptions", err)
	}
	for _, reason := range reasons {
		if !strings.Contains(err.Error(), reason) {
			t.Errorf("%q does not mention %q", err, reason)
		}
	}
}

func TestOptions_Valid_Passes(t *testing.T) {
	o := validOptions()
	o.KeyFiles = []KeyFileOptions{{Version: 1, Path: "/etc/app/key.v1", Algorithm: "chacha20poly1305"}}
	o.EphemeralKeys = []int{2}
	o.Algorithm = "Aes256Gcm"
	o.EphemeralKeyStorage = "native"
	o.EphemeralKeyRotationHours = intPtr(MaxEphemeralKeyRotationHours)
	o.EphemeralKeyRetentionHours = intPtr(24 * 365)

	if err := o.Validate(); err != nil {
		t.Error(err)
	}
}

func TestOptions_ServiceName_IsValidatedAndRequiredOnlyWhereTheNativeLibraryNeedsIt(t *testing.T) {
	reasons := map[string]string{".service": "can't start with '.'", "my..service": "can't contain '..'", "my-service": "U+002D", strings.Repeat("a", 129): "at most 128"}
	for name, reason := range reasons {
		o := validOptions()
		o.ServiceName = name
		requireInvalid(t, o, "ServiceName is invalid: ", reason)
	}

	// Managed ephemeral keys alone need no service name.
	if err := (Options{EphemeralKeys: []int{1}}).Validate(); err != nil {
		t.Errorf("managed ephemeral keys without a service name: %v", err)
	}
	for _, name := range []string{"", "   "} {
		requireInvalid(t, Options{ServiceName: name, KeyFiles: []KeyFileOptions{{Version: 1, Path: "/k"}}, DisableEphemeralKeyRotation: true},
			"A service name is required with key files")
		requireInvalid(t, Options{ServiceName: name, EphemeralKeys: []int{1}, EphemeralKeyStorage: "Native"},
			"A service name is required with native ephemeral keys")
	}
}

func TestOptions_AlgorithmAndStorage_AreChecked(t *testing.T) {
	o := validOptions()
	o.Algorithm = "Aes128Gcm"
	requireInvalid(t, o, "Algorithm must be Aes256Gcm or ChaCha20Poly1305.")

	o = validOptions()
	o.EphemeralKeyStorage = "Disk"
	requireInvalid(t, o, "EphemeralKeyStorage must be Managed or Native.")

	o = validOptions()
	o.KeyFiles = []KeyFileOptions{{Version: 0, Path: "/k", Algorithm: "Xts"}}
	requireInvalid(t, o, "KeyFiles version 0 has an unknown algorithm")
}

func TestOptions_RangesAreChecked(t *testing.T) {
	cases := []struct {
		mutate func(*Options)
		reason string
	}{
		{func(o *Options) { o.EphemeralKeyRotationHours = intPtr(0) }, "EphemeralKeyRotationHours must be between 1 and 1193"},
		{func(o *Options) { o.EphemeralKeyRotationHours = intPtr(MaxEphemeralKeyRotationHours + 1) }, "EphemeralKeyRotationHours must be between 1 and 1193"},
		{func(o *Options) { o.EphemeralKeyRetentionHours = intPtr(-1) }, "EphemeralKeyRetentionHours must be at least 1"},
	}
	for _, c := range cases {
		o := validOptions()
		c.mutate(&o)
		requireInvalid(t, o, c.reason)
	}
}

func TestOptions_ContradictorySettings_AreRefused(t *testing.T) {
	o := validOptions()
	o.DisableEphemeralKeyRotation, o.EphemeralKeyRotationHours = true, intPtr(6)
	requireInvalid(t, o, "DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set")

	o = validOptions()
	o.DisableEphemeralKeyRotation = true
	if err := o.Validate(); err != nil {
		t.Error(err)
	}
}

func TestOptions_KeysAreChecked(t *testing.T) {
	o := validOptions()
	o.EphemeralKeys = nil
	requireInvalid(t, o, "At least one key file or ephemeral key is required")

	o = validOptions()
	o.KeyFiles = []KeyFileOptions{{Version: 0, Path: " "}}
	requireInvalid(t, o, "KeyFiles version 0 is missing a path")

	o = validOptions()
	o.KeyFiles = []KeyFileOptions{{Version: 1, Path: "/a"}, {Version: 0, Path: "/b"}, {Version: 0, Path: "/c"}}
	requireInvalid(t, o, "Version 1 is registered more than once", "Version 0 is registered more than once")
}

func TestOptions_AKeyFileAboveEveryEphemeralVersion_IsRefusedWhileRotating(t *testing.T) {
	o := validOptions()
	o.KeyFiles = []KeyFileOptions{{Version: 3, Path: "/etc/app/key.v3"}, {Version: 2, Path: "/etc/app/key.v2"}}
	requireInvalid(t, o, "KeyFiles version 3 is above every ephemeral version")

	o.DisableEphemeralKeyRotation = true
	if err := o.Validate(); err != nil {
		t.Errorf("with rotation disabled: %v", err)
	}
}

func TestOptions_ReportEveryFailureAtOnce(t *testing.T) {
	requireInvalid(t, Options{ServiceName: "my..service", Algorithm: "x"},
		"ServiceName is invalid", "Algorithm must be", "At least one key file")
}

func TestOptions_Config_CarriesEverySetting(t *testing.T) {
	f := &recordingFactory{t: t}
	o := Options{
		ServiceName:                "com.example.orders",
		Algorithm:                  "chacha20poly1305",
		EphemeralKeyStorage:        "Native",
		EphemeralKeyRotationHours:  intPtr(6),
		EphemeralKeyRetentionHours: intPtr(48),
		KeyFiles:                   []KeyFileOptions{{Version: 1, Path: "/etc/app/key.v1", Algorithm: "Aes256Gcm"}, {Version: 0, Path: "/etc/app/key.v0"}},
		EphemeralKeys:              []int{2},
	}

	config, err := o.Config(f)
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case config.CryptoProviderFactory != f || config.ServiceName != "com.example.orders":
		t.Errorf("factory or service %q not carried", config.ServiceName)
	case config.Algorithm != hkdfguard.ChaCha20Poly1305 || config.EphemeralKeyStorage != hkdfguard.EphemeralKeysNative:
		t.Errorf("algorithm %v, storage %v", config.Algorithm, config.EphemeralKeyStorage)
	case config.EphemeralKeyRotation != 6*time.Hour || config.EphemeralKeyRetention != 48*time.Hour:
		t.Errorf("rotation %v, retention %v", config.EphemeralKeyRotation, config.EphemeralKeyRetention)
	case !slices.Equal(config.KeyFiles, []KeyFile{{1, "/etc/app/key.v1", hkdfguard.AES256GCM}, {0, "/etc/app/key.v0", 0}}):
		t.Errorf("key files %v", config.KeyFiles)
	case !slices.Equal(config.EphemeralKeys, []EphemeralKey{{Version: 2}}):
		t.Errorf("ephemeral keys %v", config.EphemeralKeys)
	}
}

func TestOptions_Config_LeavesUnsetSettingsAtTheirDefaults(t *testing.T) {
	config, err := Options{EphemeralKeys: []int{1}}.Config(&recordingFactory{t: t})
	if err != nil {
		t.Fatal(err)
	}
	if config.EphemeralKeyRotation != 0 || config.EphemeralKeyRetention != 0 || config.DisableEphemeralKeyRotation {
		t.Error("rotation settings changed from their defaults")
	}
	if config.Algorithm != 0 || config.EphemeralKeyStorage != hkdfguard.EphemeralKeysManaged {
		t.Errorf("algorithm %v, storage %v", config.Algorithm, config.EphemeralKeyStorage)
	}
}

func TestOptions_Config_RefusesInvalidOptions(t *testing.T) {
	if _, err := (Options{}).Config(&recordingFactory{t: t}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("error = %v", err)
	}
}

func TestOptions_FromAnAppSettingsFile_BuildAWorkingRing(t *testing.T) {
	document := []byte(`{
		"Logging": { "LogLevel": { "Default": "Information" } },
		"Security": {
			"hkdfguard": {
				"serviceName": "com.example.orders",
				"algorithm": "ChaCha20Poly1305",
				"KeyFiles": [ { "Version": 1, "Path": ` + jsonString("/etc/hkdfguard/keys/orders/key.v1") + `, "Algorithm": "Aes256Gcm" } ],
				"EphemeralKeys": [ 2 ],
				"SomeSettingThisPortDoesNotKnow": true
			}
		}
	}`)

	options, err := OptionsFromJSON(document, "Security:HkdfGuard")
	if err != nil {
		t.Fatal(err)
	}
	f := &recordingFactory{t: t}
	config, err := options.Config(f)
	if err != nil {
		t.Fatal(err)
	}
	ring := mustBuild(t, config)

	requireCurrent(t, ring, 2)
	if _, ok := ring.TryGet(bg, 1); !ok {
		t.Error("the key file's version is not registered")
	}
	providers := f.providers()
	if len(providers) != 2 {
		t.Fatalf("%d providers", len(providers))
	}
	for _, p := range providers {
		switch {
		case p.path != "" && (p.algorithm != hkdfguard.AES256GCM || p.service != "com.example.orders"):
			t.Errorf("key file opened as %v for %q", p.algorithm, p.service)
		case p.path == "" && p.algorithm != hkdfguard.ChaCha20Poly1305:
			t.Errorf("ephemeral key made as %v", p.algorithm)
		}
	}
}

func jsonString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func TestOptionsFromJSON_ReportsAMissingSectionOrBadJSON(t *testing.T) {
	cases := map[string]struct{ document, section string }{
		"missing section":       {`{"Other":{}}`, "HkdfGuard"},
		"missing nested":        {`{"Security":{}}`, "Security:HkdfGuard"},
		"not JSON":              {`{"HkdfGuard":`, "HkdfGuard"},
		"section not an object": {`{"Security":"x"}`, "Security:HkdfGuard"},
		"wrong field type":      {`{"HkdfGuard":{"EphemeralKeys":"one"}}`, "HkdfGuard"},
	}
	for name, c := range cases {
		if _, err := OptionsFromJSON([]byte(c.document), c.section); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	whole, err := OptionsFromJSON([]byte(`{"ServiceName":"svc","EphemeralKeys":[1]}`), "")
	if err != nil || whole.ServiceName != "svc" {
		t.Errorf("whole document: %+v, %v", whole, err)
	}
}

// Two sections whose names differ only in case can't both be the one meant: rather than pick one -
// whichever map iteration reaches first - the document is refused.
// encoding/json would keep the last of two members of one name; .NET's configuration refuses the
// document, and so does this.
func TestOptionsFromJSON_RefusesAMemberNamedTwice(t *testing.T) {
	for _, document := range []string{
		`{"HkdfGuard":{"ServiceName":"a","ServiceName":"b"}}`,
		`{"HkdfGuard":{"ServiceName":"a"},"HkdfGuard":{"ServiceName":"b"}}`,
		`{"HkdfGuard":{"ServiceName":"a","KeyFiles":[{"Version":1,"Version":2}]}}`,
	} {
		if _, err := OptionsFromJSON([]byte(document), "HkdfGuard"); err == nil || !strings.Contains(err.Error(), "more than once") {
			t.Errorf("%s: got %v; want it refused", document, err)
		}
	}
}

func TestOptionsFromJSON_RefusesSectionsDifferingOnlyInCase(t *testing.T) {
	for _, c := range []struct{ document, section string }{
		{`{"HkdfGuard":{"ServiceName":"a"},"hkdfguard":{"ServiceName":"b"}}`, "HkdfGuard"},
		{`{"Security":{"HkdfGuard":{}},"SECURITY":{"HkdfGuard":{}}}`, "Security:HkdfGuard"},
		{`{"Security":{"HkdfGuard":{},"HKDFGUARD":{}}}`, "security:hkdfguard"},
	} {
		_, err := OptionsFromJSON([]byte(c.document), c.section)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Errorf("%s in %s: got %v; want it refused as ambiguous", c.section, c.document, err)
		}
	}
	// One match, in any case, still reads.
	options, err := OptionsFromJSON([]byte(`{"Other":{},"hkdfGUARD":{"ServiceName":"svc"}}`), "HkdfGuard")
	if err != nil || options.ServiceName != "svc" {
		t.Errorf("%+v, %v", options, err)
	}
}

func TestOptionsFromJSON_NamesWhatItRefusesEscaped(t *testing.T) {
	for document, section := range map[string]string{
		`{"a\nb":1,"a\nb":2}`: "", `{}`: "a\nb", `[]`: "a\nb", `{"a\nb":1}`: "a\nb", `{"a\nb":{},"A\nb":{}}`: "a\nb",
	} {
		if _, err := OptionsFromJSON([]byte(document), section); err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `a\nb`) {
			t.Errorf("%s: got %q", document, err)
		}
	}
}

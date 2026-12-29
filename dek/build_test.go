package dek

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
)

func TestBuild_RefusesAnIncompleteOrOutOfRangeConfig(t *testing.T) {
	f := &recordingFactory{t: t}
	cases := map[string]func(*Config){
		"no factory":                func(c *Config) { c.CryptoProviderFactory = nil },
		"no keys":                   func(c *Config) { c.EphemeralKeys = nil },
		"key file, no service":      func(c *Config) { c.ServiceName = ""; c.KeyFiles = []KeyFile{{Version: 1, Path: "/k"}} },
		"native, no service":        func(c *Config) { c.ServiceName = ""; c.EphemeralKeyStorage = hkdfguard.EphemeralKeysNative },
		"unknown storage":           func(c *Config) { c.EphemeralKeyStorage = 7 },
		"unknown default algorithm": func(c *Config) { c.Algorithm = 9 },
		"unknown key algorithm":     func(c *Config) { c.EphemeralKeys = []EphemeralKey{{Version: 1, Algorithm: 9}} },
		"rotation too short":        func(c *Config) { c.EphemeralKeyRotation = time.Minute },
		"retention too short":       func(c *Config) { c.EphemeralKeyRetention = time.Second },
		"duplicate version":         func(c *Config) { c.KeyFiles = []KeyFile{{Version: 1, Path: "/k"}} },
		"empty key file path":       func(c *Config) { c.KeyFiles = []KeyFile{{Version: 0, Path: " "}} },
		"same key file twice": func(c *Config) {
			c.KeyFiles = []KeyFile{{Version: 0, Path: "/etc/hkdfguard/keys/a/k"}, {Version: -1, Path: "/etc/hkdfguard/keys/a/../a/k"}}
		},
	}
	for name, mutate := range cases {
		config := baseConfig(f)
		config.EphemeralKeys = ephemeral(1)
		mutate(&config)
		if _, err := Build(bg, config); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	config := baseConfig(f)
	config.ServiceName = "bad..name"
	config.EphemeralKeys = ephemeral(1)
	if _, err := Build(bg, config); !errors.Is(err, hkdfguard.ErrInvalidServiceName) {
		t.Errorf("bad service name: %v", err)
	}
	if len(f.providers()) != 0 {
		t.Errorf("an invalid config created %d providers", len(f.providers()))
	}
}

func TestBuild_AManagedEphemeralRing_NeedsNoServiceName(t *testing.T) {
	f := &recordingFactory{t: t}
	ring := mustBuild(t, Config{CryptoProviderFactory: f, EphemeralKeys: ephemeral(1)})
	requireCurrent(t, ring, 1)
}

func TestBuild_RegistersKeyFilesAndEphemeralKeys_TheHighestBeingCurrent(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{{Version: 2, Path: "/etc/hkdfguard/keys/svc/v2.key"}, {Version: 1, Path: "/etc/hkdfguard/keys/svc/v1.key"}}
	config.EphemeralKeys = ephemeral(3)
	ring := mustBuild(t, config)

	requireCurrent(t, ring, 3)
	for _, version := range []int{1, 2, 3} {
		if _, ok := ring.TryGet(bg, version); !ok {
			t.Errorf("version %d not registered", version)
		}
	}
	// Key files are opened in version order, with the service name.
	providers := f.providers()
	want, _ := filepath.Abs("/etc/hkdfguard/keys/svc/v1.key")
	if providers[0].path != want || providers[0].service != "com.example.orders" {
		t.Errorf("first opened %q for %q", providers[0].path, providers[0].service)
	}
}

func TestBuild_NeverTouchesAKeyFile_AndHandsTheFactoryAbsolutePaths(t *testing.T) {
	// A path that doesn't exist, and one in a folder nobody can read: Build passes both on as they
	// are, absolute, because only the native library looks at key files.
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{
		{Version: 1, Path: filepath.Join(dir, "missing", "v1.key")},
		{Version: 2, Path: filepath.Join(locked, "v2.key")},
		{Version: 3, Path: "relative/v3.key"},
	}
	mustBuild(t, config)

	providers := f.providers()
	wd, _ := os.Getwd()
	for i, want := range []string{filepath.Join(dir, "missing", "v1.key"), filepath.Join(locked, "v2.key"), filepath.Join(wd, "relative", "v3.key")} {
		if providers[i].path != want {
			t.Errorf("factory got %q, want %q", providers[i].path, want)
		}
	}
}

func TestBuild_TheRingDefaultAndEachKeysOverride_ReachTheFactory(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.Algorithm = hkdfguard.ChaCha20Poly1305
	config.KeyFiles = []KeyFile{{Version: 1, Path: "/k1"}, {Version: 2, Path: "/k2", Algorithm: hkdfguard.AES256GCM}}
	config.EphemeralKeys = []EphemeralKey{{Version: 3}, {Version: 4, Algorithm: hkdfguard.AES256GCM}}
	ring := mustBuild(t, config)

	want := map[int]hkdfguard.AeadAlgorithm{1: hkdfguard.ChaCha20Poly1305, 2: hkdfguard.AES256GCM, 3: hkdfguard.ChaCha20Poly1305, 4: hkdfguard.AES256GCM}
	for version, algorithm := range want {
		key, _ := ring.TryGet(bg, version)
		if key.Algorithm() != algorithm {
			t.Errorf("version %d: %v, want %v", version, key.Algorithm(), algorithm)
		}
	}

	f2 := &recordingFactory{t: t}
	ring = mustBuild(t, Config{CryptoProviderFactory: f2, EphemeralKeys: ephemeral(1)})
	if key, _ := ring.TryGet(bg, 1); key.Algorithm() != hkdfguard.AES256GCM {
		t.Errorf("the default is %v, want Aes256Gcm", key.Algorithm())
	}
}

func TestBuild_ARingWithAnAESKeyAndAChaChaKey_ReadsBoth_AndWritesUnderTheNewer(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{{Version: 1, Path: "/k1"}, {Version: 2, Path: "/k2", Algorithm: hkdfguard.ChaCha20Poly1305}}
	ring := mustBuild(t, config)
	protector, _ := ring.CreateProtector("orders")

	older, _ := ring.TryGet(bg, 1)
	value, _ := older.Encrypt(bg, []byte("old"), []byte("orders"))
	formatted, _ := ring.formatProvider.Format(bg, hkdfguard.KeyTrackingValue{KeyVersion: 1, Value: value})
	if got, err := unprotect(protector, formatted); err != nil || got != "old" {
		t.Errorf("v1 value: %q, %v", got, err)
	}
	newer := protect(t, protector, "new")
	if !strings.HasPrefix(newer, "enc::v2::") {
		t.Errorf("wrote %q", newer)
	}
	if got, _ := unprotect(protector, newer); got != "new" {
		t.Errorf("v2 value: %q", got)
	}
}

func TestBuild_NativeStorage_CreatesNativeEphemeralKeys_WithTheServiceName(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.EphemeralKeyStorage = hkdfguard.EphemeralKeysNative
	config.EphemeralKeys = ephemeral(1)
	mustBuild(t, config)
	if f.natives != 1 || f.ephemerals != 0 || !f.providers()[0].native || f.providers()[0].service != "com.example.orders" {
		t.Errorf("natives %d, managed %d", f.natives, f.ephemerals)
	}
}

func TestBuild_NativeStorageTheFactoryCantDo_FailsTheBuild_WithNoFallback(t *testing.T) {
	f := &recordingFactory{t: t}
	f.fail(hkdfguard.ErrUnsupported)
	config := baseConfig(f)
	config.EphemeralKeyStorage = hkdfguard.EphemeralKeysNative
	config.EphemeralKeys = ephemeral(1)
	if _, err := Build(bg, config); !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("error = %v", err)
	}
	if f.ephemerals != 0 {
		t.Error("fell back to a managed key")
	}
}

func TestBuild_AKeyFileAboveEveryEphemeralVersion_IsRefusedWhileRotating_BeforeOpeningAnyFile(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{{Version: 5, Path: "/k"}}
	config.EphemeralKeys = ephemeral(1)
	if _, err := Build(bg, config); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "version 5") {
		t.Errorf("error = %v", err)
	}
	if len(f.providers()) != 0 {
		t.Error("opened a key file")
	}
	config.DisableEphemeralKeyRotation = true
	mustBuild(t, config)
}

func TestBuild_UsesTheConfiguredFormatProvider(t *testing.T) {
	format, _ := NewDefaultFormatProviderWithLimit(100)
	config := baseConfig(&recordingFactory{t: t})
	config.EphemeralKeys = ephemeral(1)
	config.FormatProvider = format
	if ring := mustBuild(t, config); ring.formatProvider != format {
		t.Error("the format provider was not used")
	}
}

func TestBuild_FailingPartway_ClosesEveryKeyItCreated(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{{Version: 1, Path: "/k1"}}
	config.EphemeralKeys = ephemeral(2)
	failure := errors.New("no KEK")
	f.onCreate = func() { f.fail(failure) }

	if _, err := Build(bg, config); !errors.Is(err, failure) {
		t.Fatalf("error = %v", err)
	}
	for _, p := range f.providers() {
		if p.closes() != 1 {
			t.Errorf("a provider was closed %d times", p.closes())
		}
	}
}

func TestBuild_WhenCancelled_CreatesNothing(t *testing.T) {
	f := &recordingFactory{t: t}
	config := baseConfig(f)
	config.EphemeralKeys = ephemeral(1)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := Build(ctx, config); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
	if len(f.providers()) != 0 {
		t.Error("created a key")
	}
}

func TestBuild_AFactoryErrorOpeningAKeyFile_FailsTheBuild_WithThatError(t *testing.T) {
	f := &recordingFactory{t: t}
	failure := errors.New("FileOutsideRoots")
	f.fail(failure)
	config := baseConfig(f)
	config.KeyFiles = []KeyFile{{Version: 1, Path: "/tmp/k"}}
	if _, err := Build(bg, config); !errors.Is(err, failure) {
		t.Errorf("error = %v", err)
	}
}

func TestBuild_AnUnprintableKeyFilePath_IsEscapedInTheError(t *testing.T) {
	config := baseConfig(&recordingFactory{t: t})
	config.KeyFiles = []KeyFile{{Version: 1, Path: "/k\nlevel=ERROR"}, {Version: 2, Path: "/k\nlevel=ERROR"}}
	_, err := Build(bg, config)
	if !errors.Is(err, ErrInvalidConfig) || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `k\nlevel=ERROR`) {
		t.Fatalf("got %q; want ErrInvalidConfig naming the path escaped", err)
	}
}

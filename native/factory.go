package native

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// Factory is the hkdfguard.CryptoProviderFactory for a host with the native HkdfGuard library
// installed: key files and native ephemeral keys open in the library's protected memory, and
// managed ephemeral keys come from cryptoprovider/managed. Pass it as dek.Config's
// CryptoProviderFactory.
//
// Only the native library reads key files: this type hands it the path and never touches the file.
// Each key is opened with a probe that runs every check a first call would, so a bad key fails
// dek.Build rather than its first Encrypt.
//
// One DEK has one algorithm. Within a process, the factory remembers the algorithm each (service,
// key file) was first opened with, for the life of the process, and refuses to open it under the
// other. The guard is for configuration mistakes, and compares the key file path as given
// (ignoring case on Windows only). It never looks at the file, so it can't tell that two paths
// name one file: a hard link, a copy, or on macOS a spelling in other case. Symbolic links,
// junctions and short names are the native library's to refuse, and it does. Opening one DEK under
// both algorithms is no cryptographic break: each algorithm's key is derived from the DEK
// separately.
type Factory struct {
	load   func() (kmsLibrary, error)
	logger *slog.Logger
	goos   string
}

var _ hkdfguard.CryptoProviderFactory = (*Factory)(nil)

// Option configures a Factory.
type Option func(*Factory)

// WithLogger sets where each native key's state changes (suspended, resumed, at its limits) and
// managed ephemeral keys' budget warnings are logged.
func WithLogger(logger *slog.Logger) Option {
	return func(f *Factory) { f.logger = logger }
}

// NewFactory returns a Factory over the installed native library, which is verified and loaded on
// first use.
func NewFactory(opts ...Option) *Factory {
	f := &Factory{load: hostLibrary, goos: runtime.GOOS}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// algorithmByKeyFile maps (service, key file path) to the algorithm it was opened with: one DEK,
// one algorithm, for the whole process.
var algorithmByKeyFile sync.Map

// OpenKeyFile opens the key file's native session, with the probe, and returns a provider bound to
// it. keyFilePath must be absolute; it is never read here.
//
// It fails with an error wrapping hkdfguard.ErrInvalidServiceName or hkdfguard.ErrInvalidAlgorithm
// for a bad argument, fs.ErrInvalid for a path that is empty, holds a NUL or isn't absolute,
// hkdfguard.ErrInvalidAlgorithm also for a key file opened in this process under the other
// algorithm, hkdfguard.ErrUnsupported when the library lacks encrypt and decrypt or can't use the
// algorithm, and an *Error for the library's refusal of the key file (fs.ErrNotExist,
// fs.ErrPermission, hkdfguard.ErrInvalidKeyFile and the rest). The loader's errors
// (ErrNotInstalled, ErrUntrusted, ErrUnsupportedPlatform) are returned as they are. ctx is checked
// before the native call, which can't be cancelled.
func (f *Factory) OpenKeyFile(ctx context.Context, serviceName, keyFilePath string, algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	if err := hkdfguard.ValidateServiceName(serviceName); err != nil {
		return nil, err
	}
	if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
		return nil, err
	}
	switch {
	case keyFilePath == "":
		return nil, fmt.Errorf("native: the key file path is empty: %w", fs.ErrInvalid)
	case strings.IndexByte(keyFilePath, 0) >= 0:
		return nil, fmt.Errorf("native: the key file path '%s' contains a NUL byte: %w", printable.Text(keyFilePath), fs.ErrInvalid)
	case !filepath.IsAbs(keyFilePath):
		return nil, fmt.Errorf("native: the key file path '%s' is not absolute: %w", printable.Text(keyFilePath), fs.ErrInvalid)
	}

	library, err := f.library(CapabilityAead, "encrypt and decrypt")
	if err != nil {
		return nil, err
	}

	mapKey := serviceName + "\x00" + keyFilePath
	if f.goos == "windows" {
		mapKey = strings.ToLower(mapKey)
	}
	if existing, ok := algorithmByKeyFile.Load(mapKey); ok && existing != algorithm {
		return nil, mixedAlgorithms(serviceName, keyFilePath, existing.(hkdfguard.AeadAlgorithm), algorithm)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	provider := newProvider(library, serviceName, keyFilePath, nil, algorithm, f.logger)
	if err := provider.open(); err != nil {
		return nil, err
	}
	if existing, _ := algorithmByKeyFile.LoadOrStore(mapKey, algorithm); existing != algorithm {
		_ = provider.Close()
		return nil, mixedAlgorithms(serviceName, keyFilePath, existing.(hkdfguard.AeadAlgorithm), algorithm)
	}
	return provider, nil
}

// CreateNativeEphemeral creates a native ephemeral key: a DEK the library generates and wraps under
// the service's KEK, held as its payload in this process's memory only, and probed as a key file
// is. Its session is released, and the payload zeroed, when the provider is closed.
//
// Creating one is a KEK operation (tens to hundreds of milliseconds on a TPM). The payload isn't
// secret - it opens only through the service's KEK, as the same identity - but a key whose only
// copy is in this process is what makes it ephemeral. A copy of the payload (from a memory dump,
// say) still opens while the KEK exists: a service whose keys must not survive the process at all
// should use a KEK from the native ephemeral provider.
//
// It fails as OpenKeyFile does for its arguments, with hkdfguard.ErrUnsupported when the library
// lacks wrapped keys, and with an *Error for no KEK for the service, one this identity can't use,
// the policy's max_wrapped_sessions reached, or any other refusal.
func (f *Factory) CreateNativeEphemeral(ctx context.Context, serviceName string, algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	if err := hkdfguard.ValidateServiceName(serviceName); err != nil {
		return nil, err
	}
	if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
		return nil, err
	}
	library, err := f.library(CapabilityWrapped, "native ephemeral keys (wrapped keys)")
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	identity := keyIdentity{service: serviceName, algorithm: algorithm}
	buffer := make([]byte, WrappedMaxLength)
	defer hkdfguard.Wipe(buffer)
	status, written := library.generateAndWrapDEK(serviceName, buffer)
	if status != statusOK {
		return nil, mapStatus(status, phaseOpen, identity, library.describeStatus)
	}
	if written <= 0 || int(written) > len(buffer) {
		return nil, fmt.Errorf("native: %s: the native library reported a payload of %d bytes", identity, written)
	}
	payload := make([]byte, written)
	copy(payload, buffer)

	provider := newProvider(library, serviceName, "", payload, algorithm, f.logger)
	if err := provider.open(); err != nil {
		_ = provider.Close() // releases the session the probe may have opened, and zeroes the payload
		return nil, err
	}
	return provider, nil
}

// CreateEphemeral returns a managed in-memory key (cryptoprovider/managed): it needs no native
// library.
func (f *Factory) CreateEphemeral(algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	return managed.NewInMemoryProvider(algorithm, f.logger)
}

// library loads the native library and requires capability of it.
func (f *Factory) library(capability Capabilities, what string) (kmsLibrary, error) {
	library, err := f.load()
	if err != nil {
		return nil, err
	}
	if !library.capabilities().Has(capability) {
		return nil, fmt.Errorf("native: the installed native HkdfGuard library does not support %s: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later: %w",
			what, hkdfguard.ErrUnsupported)
	}
	return library, nil
}

func mixedAlgorithms(serviceName, keyFilePath string, first, second hkdfguard.AeadAlgorithm) error {
	return fmt.Errorf("native: key file '%s' of service '%s' was opened in this process with %s, and can't be opened with %s - a DEK has one algorithm for its whole life: %w",
		keyFilePath, serviceName, first, second, hkdfguard.ErrInvalidAlgorithm)
}

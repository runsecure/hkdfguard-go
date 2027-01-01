package native

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// SecretSource is a hkdfguard.ProtectedReadOnlyCache over protected-secret files - passwords
// written by hkdfguard protect, each wrapped under a service's KEK and bound to its secret name -
// for a certificate's password, say (options/certificate). Only the native library reads the
// files, with its ownership, permission and key file root checks.
//
// Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
// comes from the keychain, and on Windows from the certificate store; neither needs a password, so
// those libraries don't protect secrets and NewSecretSource refuses there.
//
//	printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
//	    -sid tls-pfx-password --secret-stdin \
//	    -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
//
// Nothing is cached: every lookup reads the file and unwraps the secret again, into a buffer
// zeroed as soon as it has been copied out, so a password protected again is picked up at the next
// load. Names are compared ignoring ASCII case, as every protected cache compares them; the native
// library binds the exact lowercase name, which is the one given here. A name not in the map is
// reported missing: Decrypt returns 0. Safe for concurrent use.
type SecretSource struct {
	library kmsLibrary
	service string
	files   map[string]protectedSecret // by the name in ASCII lowercase
}

type protectedSecret struct {
	name string // exactly as given, and as the library binds it
	path string
}

var _ hkdfguard.ProtectedReadOnlyCache = (*SecretSource)(nil)

// IsValidSecretName reports whether name is a secret name the native library accepts: 1 to 64
// bytes of lowercase ASCII letters, digits, '.', '_' and '-'. Uppercase is refused, not folded,
// because the library binds the exact name into the secret's wrapping key.
func IsValidSecretName(name string) bool {
	if name == "" || len(name) > SecretNameMaxLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// NewSecretSource returns a SecretSource for serviceName's protected secrets: protectedSecretFiles
// maps each secret's name, as given to hkdfguard protect -sid, to the absolute path of the file it
// wrote. The map is copied.
//
// It fails with an error wrapping hkdfguard.ErrInvalidServiceName for a bad service name;
// fs.ErrInvalid for a secret name that isn't 1-64 bytes of lowercase ASCII letters, digits, '.',
// '_' and '-', or a path that is empty, holds a NUL or isn't absolute; hkdfguard.ErrUnsupported off
// Linux, or when the installed library can't unwrap secrets; and with the loader's errors
// (ErrNotInstalled, ErrUntrusted, ErrUnsupportedPlatform).
func NewSecretSource(serviceName string, protectedSecretFiles map[string]string) (*SecretSource, error) {
	return newSecretSource(hostLibrary, runtime.GOOS, serviceName, protectedSecretFiles)
}

func newSecretSource(load func() (kmsLibrary, error), goos, serviceName string, protectedSecretFiles map[string]string) (*SecretSource, error) {
	if err := hkdfguard.ValidateServiceName(serviceName); err != nil {
		return nil, err
	}
	files := make(map[string]protectedSecret, len(protectedSecretFiles))
	for name, path := range protectedSecretFiles {
		if !IsValidSecretName(name) {
			return nil, fmt.Errorf("native: '%s' isn't a secret name: 1 to %d lowercase ASCII letters, digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid: %w",
				printable.Text(name), SecretNameMaxLength, fs.ErrInvalid)
		}
		if path == "" || strings.IndexByte(path, 0) >= 0 || !filepath.IsAbs(path) {
			return nil, fmt.Errorf("native: the protected-secret file for '%s' must be an absolute path, not '%s': %w", name, printable.Text(path), fs.ErrInvalid)
		}
		files[name] = protectedSecret{name: name, path: path}
	}

	if goos != "linux" {
		return nil, fmt.Errorf("native: %s: %w", noSecretsMessage(false), hkdfguard.ErrUnsupported)
	}
	library, err := load()
	if err != nil {
		return nil, err
	}
	if !library.capabilities().Has(CapabilitySecrets) {
		return nil, fmt.Errorf("native: %s: %w", noSecretsMessage(true), hkdfguard.ErrUnsupported)
	}
	return &SecretSource{library: library, service: serviceName, files: files}, nil
}

// noSecretsMessage is why a library without the Secrets group can't be used: on Linux, an old or
// broken install; elsewhere, protected secrets don't exist, and the certificate belongs in the OS
// store.
func noSecretsMessage(isLinux bool) string {
	if isLinux {
		return "the installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later"
	}
	return "protected-secret files are Linux only. On macOS, load the certificate from the keychain; on Windows, from the certificate store. Neither needs a password"
}

// lookup is the protected secret name names, ignoring ASCII case only. A name with anything but
// ASCII in it is none: strings.ToLower and strings.EqualFold fold Unicode, under which the Kelvin
// sign (U+212A) is a 'k'.
func (s *SecretSource) lookup(name string) (protectedSecret, bool) {
	for i := 0; i < len(name); i++ {
		if name[i] >= utf8.RuneSelf {
			return protectedSecret{}, false
		}
	}
	secret, ok := s.files[strings.ToLower(name)]
	if ok && !strings.EqualFold(secret.name, name) {
		return protectedSecret{}, false
	}
	return secret, ok
}

// MaxDecryptedLength is, for a known name, the longest secret the library protects
// (SecretMaxLength): never less than the secret's length. The file isn't read.
func (s *SecretSource) MaxDecryptedLength(_ context.Context, name string) (int, bool, error) {
	if _, ok := s.lookup(name); !ok {
		return 0, false, nil
	}
	return SecretMaxLength, true, nil
}

// Decrypt reads name's protected-secret file and unwraps the secret into result, returning its
// length, or 0 for a name not in the map. The secret is checked to be UTF-8 text, as a password
// is; one that isn't is refused, with result zeroed.
//
// It fails with ErrBufferTooSmall for a result smaller than the secret (zeroed), and an *Error for
// the library's refusal: fs.ErrNotExist, fs.ErrPermission (unreadable, untrusted, or outside the
// policy's key file roots), hkdfguard.ErrInvalidKeyFile (not a protected-secret file), or one that
// unwraps to nothing for a wrong service or secret name or an altered file.
func (s *SecretSource) Decrypt(ctx context.Context, name string, result []byte) (int, error) {
	secret, ok := s.lookup(name)
	if !ok {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	identity := keyIdentity{service: s.service, keyFilePath: secret.path, secretName: secret.name}

	// The wrapped payload is ciphertext, not the secret; the secret goes only into plain.
	wrapped := make([]byte, SecretWrappedMaxLength)
	plain := make([]byte, SecretMaxLength)
	defer hkdfguard.Wipe(plain)
	defer hkdfguard.Wipe(wrapped)

	status, wrappedLength := s.library.openSecretFile(secret.path, wrapped)
	if status != statusOK {
		return 0, mapStatus(status, phaseOpen, identity, s.library.describeStatus)
	}
	if wrappedLength <= 0 || int(wrappedLength) > len(wrapped) {
		return 0, fmt.Errorf("native: %s: the native library reported a payload of %d bytes", identity, wrappedLength)
	}

	status, length := s.library.unwrapSecret(s.service, secret.name, wrapped[:wrappedLength], plain)
	if status != statusOK {
		return 0, mapStatus(status, phaseOpen, identity, s.library.describeStatus)
	}
	if length <= 0 || int(length) > len(plain) {
		return 0, fmt.Errorf("native: %s: the native library reported a secret of %d bytes", identity, length)
	}
	if !utf8.Valid(plain[:length]) {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("native: %s: the secret isn't UTF-8 text", identity)
	}
	if int(length) > len(result) {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("%w: the secret is %d bytes; result holds %d", ErrBufferTooSmall, length, len(result))
	}
	return copy(result, plain[:length]), nil
}

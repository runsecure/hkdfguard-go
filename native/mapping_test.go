package native

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

var (
	fileKey      = keyIdentity{service: "test.service", keyFilePath: "/etc/hkdfguard/keys/test.service/k.bin", algorithm: hkdfguard.AES256GCM}
	ephemeralKey = keyIdentity{service: "test.service", algorithm: hkdfguard.ChaCha20Poly1305}
	secretKey    = keyIdentity{service: "test.service", keyFilePath: "/etc/hkdfguard/keys/test.service/pw.secret", secretName: "pw"}
)

func TestMapStatus_GivesEachStatusItsSentinel(t *testing.T) {
	sentinels := map[int32]error{
		errFileNotFound:           fs.ErrNotExist,
		errFileAccessDenied:       fs.ErrPermission,
		errFileUntrusted:          fs.ErrPermission,
		errFileOutsideRoots:       fs.ErrPermission,
		errFileTooShort:           hkdfguard.ErrInvalidKeyFile,
		errFileTooLong:            hkdfguard.ErrInvalidKeyFile,
		errFilePlaintextKey:       hkdfguard.ErrInvalidKeyFile,
		errFileMalformed:          hkdfguard.ErrInvalidKeyFile,
		errSessionSuspended:       hkdfguard.ErrKeyAccessSuspended,
		errEncryptionLimitReached: hkdfguard.ErrEncryptionLimitReached,
		errKeyRotationRequired:    hkdfguard.ErrEncryptionLimitReached,
		errPayloadExpired:         hkdfguard.ErrKeyExpired,
		errCiphertextAuthFailed:   hkdfguard.ErrAuthenticationFailed,
		statusNotSupported:        hkdfguard.ErrUnsupported,
	}
	every := []error{fs.ErrNotExist, fs.ErrPermission, hkdfguard.ErrInvalidKeyFile, hkdfguard.ErrKeyAccessSuspended,
		hkdfguard.ErrEncryptionLimitReached, hkdfguard.ErrKeyExpired, hkdfguard.ErrAuthenticationFailed, hkdfguard.ErrUnsupported}

	for status := int32(-130); status < 0; status++ {
		for _, during := range []phase{phaseOpen, phaseEncrypt, phaseDecrypt} {
			err := mapStatus(status, during, fileKey, describeStatus)
			var nativeErr *Error
			if !errors.As(err, &nativeErr) || nativeErr.Status != status {
				t.Fatalf("%d: %#v", status, err)
			}
			want := sentinels[status]
			if status == errAlgorithmUnsupported && during == phaseOpen {
				want = hkdfguard.ErrUnsupported
			}
			for _, sentinel := range every {
				if errors.Is(err, sentinel) != (sentinel == want) {
					t.Errorf("%d during %d: errors.Is(%v) = %v", status, during, sentinel, !(sentinel == want))
				}
			}
		}
	}
	if err := mapStatus(statusNotSupported, phaseEncrypt, fileKey, describeStatus); !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("statusNotSupported = %v", err)
	}
}

func TestMapStatus_NamesTheKey_AndTheStatus(t *testing.T) {
	err := mapStatus(errFileNotFound, phaseOpen, fileKey, describeStatus)
	if !strings.HasPrefix(err.Error(), "Key file '"+fileKey.keyFilePath+"' of service 'test.service'") || !strings.Contains(err.Error(), "(native status -32)") {
		t.Errorf("message = %q", err)
	}

	err = mapStatus(errKEKNotFound, phaseOpen, ephemeralKey, describeStatus)
	if !strings.HasPrefix(err.Error(), "The native ephemeral key of service 'test.service'") || !strings.Contains(err.Error(), "hkdfguard provision") {
		t.Errorf("message = %q", err)
	}

	err = mapStatus(errPayloadAuthFailed, phaseOpen, secretKey, describeStatus)
	if !strings.Contains(err.Error(), "(secret 'pw')") || !strings.Contains(err.Error(), "wrong service or secret name") {
		t.Errorf("message = %q", err)
	}
}

func TestMapStatus_AFileStatusDuringAnOperation_ComesFromAReopen(t *testing.T) {
	open := mapStatus(errFileNotFound, phaseOpen, fileKey, describeStatus)
	encrypt := mapStatus(errFileNotFound, phaseEncrypt, fileKey, describeStatus)

	if strings.Contains(open.Error(), "could not be reopened") || !strings.HasPrefix(encrypt.Error(), fileKey.String()+" could not be reopened.") {
		t.Errorf("open = %q; encrypt = %q", open, encrypt)
	}
	if !errors.Is(encrypt, fs.ErrNotExist) {
		t.Errorf("encrypt = %v", encrypt)
	}
}

func TestMapStatus_NamesEachPlatformsPolicySetting(t *testing.T) {
	checks := []struct {
		goos   string
		status int32
		key    keyIdentity
		want   string
	}{
		{"linux", errSessionLimitReached, fileKey, "[session] max_sessions"},
		{"linux", errSessionLimitReached, ephemeralKey, "[session] max_wrapped_sessions"},
		{"darwin", errSessionLimitReached, fileKey, "SessionMaxSessions"},
		{"windows", errSessionLimitReached, ephemeralKey, "SessionMaxWrappedSessions"},
		{"linux", errKeyRotationRequired, fileKey, "[payloads] encrypt_max_age_seconds"},
		{"darwin", errKeyRotationRequired, fileKey, "PayloadEncryptMaxAgeSeconds"},
		{"linux", errPayloadExpired, fileKey, "[payloads] max_age_seconds"},
		{"windows", errPayloadExpired, fileKey, "PayloadMaxAgeSeconds"},
		{"linux", errMemoryProtectionFailed, fileKey, "require_locked_memory / use_secretmem"},
		{"windows", errMemoryProtectionFailed, fileKey, "SessionUseVbsEnclave"},
		{"windows", errMemoryProtectionFailed, fileKey, "SetProcessWorkingSetSizeEx"},
		{"windows", errMemoryProtectionFailed, fileKey, "native.ReserveSessionMemory"},
		{"linux", errFileOutsideRoots, fileKey, "not beneath a folder the native policy allows"},
	}
	for _, c := range checks {
		if err := mapStatusOn(c.goos, c.status, phaseOpen, c.key, describeStatus); !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %d: %q, want it to mention %q", c.goos, c.status, err, c.want)
		}
	}
	if err := mapStatusOn("linux", errMemoryProtectionFailed, phaseOpen, fileKey, describeStatus); strings.Contains(err.Error(), "SetProcessWorkingSetSizeEx") {
		t.Errorf("linux gives Windows advice: %q", err)
	}
}

func TestMapStatus_AnAuthenticationFailure_NamesTheAlgorithm_NotTheValue(t *testing.T) {
	err := mapStatus(errCiphertextAuthFailed, phaseDecrypt, ephemeralKey, describeStatus)

	if !strings.Contains(err.Error(), "ChaCha20Poly1305") {
		t.Errorf("message = %q", err)
	}
}

func TestStatusDetail_SurvivesAPanickingOrMissingDescriber(t *testing.T) {
	if got := statusDetail(-5, func(int32) string { panic("boom") }); got != "(native status -5)" {
		t.Errorf("panicking = %q", got)
	}
	if got := statusDetail(-5, nil); got != "(native status -5)" {
		t.Errorf("nil = %q", got)
	}
	if got := statusDetail(statusNotSupported, nil); !strings.Contains(got, "not supported") {
		t.Errorf("not supported = %q", got)
	}
}

func TestCapabilities_StringAndHas(t *testing.T) {
	all := CapabilityAead | CapabilitySecrets | CapabilityHardening | CapabilityWrapped
	if Capabilities(0).String() != "None" || all.String() != "Aead|Secrets|Hardening|Wrapped" {
		t.Errorf("strings = %q, %q", Capabilities(0), all)
	}
	if !all.Has(CapabilityAead|CapabilityWrapped) || CapabilityAead.Has(CapabilityAead|CapabilityWrapped) {
		t.Error("Has")
	}
}

func TestCapabilitiesOf_NeedsEveryExportOfAGroup(t *testing.T) {
	exports := map[string]bool{
		"hkdfguard_encrypt": true, "hkdfguard_decrypt": true,
		"hkdfguard_open_secret_file":          true, // without hkdfguard_unwrap_secret
		"hkdfguard_harden_process_with_flags": true,
		"hkdfguard_generate_and_wrap_dek":     true, "hkdfguard_encrypt_wrapped": true, "hkdfguard_decrypt_wrapped": true,
	}
	if got := capabilitiesOf(func(e string) bool { return exports[e] }); got != CapabilityAead|CapabilityHardening {
		t.Errorf("capabilities = %v", got)
	}
}

func TestGuarded_RefusesNULsAndMissingGroups_WithoutANativeCall(t *testing.T) {
	library := &fakeLibrary{}
	g := guarded{library}

	if status, _ := g.encrypt("test\x00service", "/k", 1, nil, nil, make([]byte, 64)); status != errInvalidArgument {
		t.Errorf("NUL in the service = %d", status)
	}
	if status, _ := g.decrypt("test.service", "/k\x00", 1, nil, nil, nil); status != errInvalidArgument {
		t.Errorf("NUL in the path = %d", status)
	}
	if status, _ := g.openSecretFile("/s", make([]byte, 8)); status != statusNotSupported {
		t.Errorf("no Secrets group = %d", status)
	}
	if status := (guarded{withCaps(0)}).hardenProcess(0); status != statusNotSupported {
		t.Errorf("no Hardening group = %d", status)
	}
	if library.encryptCalls != 0 || library.decryptCalls != 0 {
		t.Error("a refused call reached the library")
	}
}

func TestHardenProcess_WithoutTheGroup_IsUnsupported(t *testing.T) {
	err := hardenProcess(guarded{withCaps(CapabilityAead)}, 0)

	if !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("error = %v", err)
	}
}

func TestProvider_NeverLogsOrReturnsThePayload(t *testing.T) {
	logger, handler := newCapturingLogger()
	library := &fakeLibrary{}
	p := ephemeralFake(t, library, WithLogger(logger))
	library.encryptHook = func(string, []byte) int32 { return errKeyRotationRequired }

	_, err := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))

	payload := string(p.payload)
	if strings.Contains(err.Error(), payload) {
		t.Error("the error carries the payload")
	}
	for _, r := range handler.records {
		if strings.Contains(r.Message, payload) {
			t.Error("a log record carries the payload")
		}
	}
	if records := handler.withEventID(18); len(records) != 1 || !strings.Contains(records[0].Message, "The ring rotates to a new ephemeral key.") {
		t.Errorf("rotation records = %v", records)
	}
}

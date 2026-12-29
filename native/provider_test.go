package native

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
)

// capturingHandler records slog records.
type capturingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *capturingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *capturingHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *capturingHandler) WithGroup(string) slog.Handler            { return h }
func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

func (h *capturingHandler) withEventID(id int64) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var matched []slog.Record
	for _, r := range h.records {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "event.id" && a.Value.Int64() == id {
				matched = append(matched, r)
				return false
			}
			return true
		})
	}
	return matched
}

func newCapturingLogger() (*slog.Logger, *capturingHandler) {
	h := &capturingHandler{}
	return slog.New(h), h
}

// testKeyFile is an absolute key file path unique to the test, so the process-wide algorithm guard
// never sees it from another test.
func testKeyFile(t *testing.T) string {
	return fakeAbsolutePath("/etc/hkdfguard/keys/test.service/" + strings.ReplaceAll(t.Name(), "/", "_") + ".bin")
}

// fakeAbsolutePath makes a slash-separated, rooted path absolute on this platform: as it is on
// Unix, and under C:\ on Windows, where a path without a drive is not absolute. The fake library
// never opens it.
func fakeAbsolutePath(path string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(path)
	}
	return path
}

func openFake(t *testing.T, library *fakeLibrary, algorithm hkdfguard.AeadAlgorithm, opts ...Option) *Provider {
	t.Helper()
	provider, err := fakeFactory(library, opts...).OpenKeyFile(context.Background(), "test.service", testKeyFile(t), algorithm)
	if err != nil {
		t.Fatalf("OpenKeyFile = %v", err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	return provider.(*Provider)
}

func ephemeralFake(t *testing.T, library *fakeLibrary, opts ...Option) *Provider {
	t.Helper()
	provider, err := fakeFactory(library, opts...).CreateNativeEphemeral(context.Background(), "test.service", hkdfguard.AES256GCM)
	if err != nil {
		t.Fatalf("CreateNativeEphemeral = %v", err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	return provider.(*Provider)
}

func TestProvider_RoundTripsInTheValueForm_UnderEitherAlgorithm(t *testing.T) {
	for _, algorithm := range []hkdfguard.AeadAlgorithm{hkdfguard.AES256GCM, hkdfguard.ChaCha20Poly1305} {
		t.Run(algorithm.String(), func(t *testing.T) {
			p := openFake(t, &fakeLibrary{}, algorithm)
			for _, length := range []int{0, 1, 2, 3, 100} {
				plaintext := bytes.Repeat([]byte{'p'}, length)
				value := make([]byte, p.ValueBufferLength(length))
				n, err := p.Encrypt(context.Background(), bytes.Clone(plaintext), []byte("aad"), value)
				if err != nil || n != AeadValueLength(length) || len(value) != n+1 || !hkdfguard.IsCanonicalValue(value[:n]) {
					t.Fatalf("%d bytes: Encrypt = %d, %v", length, n, err)
				}
				result := make([]byte, p.MaxPlaintextLength(n))
				m, err := p.Decrypt(context.Background(), value[:n], []byte("aad"), result)
				if err != nil || !bytes.Equal(result[:m], plaintext) {
					t.Errorf("%d bytes: Decrypt = %d, %v", length, m, err)
				}
			}
		})
	}
}

func TestProvider_ReportsWhatItIs(t *testing.T) {
	file := openFake(t, &fakeLibrary{}, hkdfguard.ChaCha20Poly1305)
	ephemeral := ephemeralFake(t, &fakeLibrary{})

	if file.ServiceName() != "test.service" || file.KeyFilePath() != testKeyFile(t) || file.IsNativeEphemeral() || file.Algorithm() != hkdfguard.ChaCha20Poly1305 {
		t.Errorf("key file provider = %q, %q, %v, %v", file.ServiceName(), file.KeyFilePath(), file.IsNativeEphemeral(), file.Algorithm())
	}
	if ephemeral.KeyFilePath() != "" || !ephemeral.IsNativeEphemeral() || ephemeral.Algorithm() != hkdfguard.AES256GCM {
		t.Errorf("ephemeral provider = %q, %v, %v", ephemeral.KeyFilePath(), ephemeral.IsNativeEphemeral(), ephemeral.Algorithm())
	}
	if file.ValueBufferLength(0) != 41 || file.MaxPlaintextLength(40) != hkdfguard.MaxPlaintextLength(40) {
		t.Errorf("sizes = %d, %d", file.ValueBufferLength(0), file.MaxPlaintextLength(40))
	}
}

func TestProvider_Encrypt_ZeroesThePlaintext_OnEveryPath(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)
	cases := map[string]func(plaintext []byte) error{
		"success": func(plaintext []byte) error {
			_, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, p.ValueBufferLength(len(plaintext))))
			return err
		},
		"buffer too small": func(plaintext []byte) error {
			_, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, 4))
			return err
		},
		"cancelled": func(plaintext []byte) error {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := p.Encrypt(ctx, plaintext, nil, make([]byte, p.ValueBufferLength(len(plaintext))))
			return err
		},
		"native refusal": func(plaintext []byte) error {
			library.encryptHook = func(string, []byte) int32 { return errEncryptionLimitReached }
			defer func() { library.encryptHook = nil }()
			_, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, p.ValueBufferLength(len(plaintext))))
			return err
		},
	}
	for name, encrypt := range cases {
		plaintext := []byte("secret plaintext")
		err := encrypt(plaintext)
		if (name == "success") != (err == nil) {
			t.Errorf("%s: error = %v", name, err)
		}
		if !hkdfguard.IsZero(plaintext) {
			t.Errorf("%s: the plaintext was not zeroed", name)
		}
	}
}

func TestProvider_Encrypt_RefusesABufferTooSmall_WithoutANativeCall(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)
	calls := library.encryptCalls

	_, err := p.Encrypt(context.Background(), []byte("abc"), nil, make([]byte, AeadValueLength(3)))

	if !errors.Is(err, ErrBufferTooSmall) || library.encryptCalls != calls {
		t.Errorf("error = %v after %d native calls", err, library.encryptCalls-calls)
	}
}

func TestProvider_Encrypt_RefusesAWrongWrittenCount(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)
	shortWriter := &shortWritingLibrary{fakeLibrary: library}
	p.library = shortWriter

	value := make([]byte, p.ValueBufferLength(3))
	_, err := p.Encrypt(context.Background(), []byte("abc"), nil, value)

	if err == nil || !strings.Contains(err.Error(), "reported writing") || !hkdfguard.IsZero(value) {
		t.Errorf("error = %v; value zeroed: %v", err, hkdfguard.IsZero(value))
	}
}

// shortWritingLibrary reports one character fewer than it wrote.
type shortWritingLibrary struct{ *fakeLibrary }

func (s *shortWritingLibrary) encrypt(service, keyFilePath string, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	status, written := s.fakeLibrary.encrypt(service, keyFilePath, algorithm, aad, plaintext, value)
	return status, written - 1
}

func TestProvider_Decrypt_RefusesAnImpossibleValue_OrABufferTooSmall_WithoutANativeCall(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)

	for _, value := range []string{"", "AAAA", strings.Repeat("A", 39), strings.Repeat("A", 41), strings.Repeat("A", 36)} {
		if _, err := p.Decrypt(context.Background(), []byte(value), nil, make([]byte, 64)); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%d characters: error = %v, want ErrInvalidValue", len(value), err)
		}
	}
	if _, err := p.Decrypt(context.Background(), []byte(strings.Repeat("A", 44)), nil, make([]byte, 2)); !errors.Is(err, ErrBufferTooSmall) {
		t.Errorf("error = %v, want ErrBufferTooSmall", err)
	}
	if library.decryptCalls != 0 {
		t.Errorf("%d native calls", library.decryptCalls)
	}
}

// result is zeroed on a failure that never reaches the library too, not only on a native one: a
// caller reusing a buffer must not find an earlier plaintext in it.
func TestProvider_Decrypt_ZeroesTheResult_OnFailuresBeforeTheNativeCall(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)
	closed := openFake(t, &fakeLibrary{}, hkdfguard.AES256GCM)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	value := []byte(strings.Repeat("A", 44))

	for name, decrypt := range map[string]func(result []byte) error{
		"closed": func(result []byte) error {
			_, err := closed.Decrypt(context.Background(), value, nil, result)
			return err
		},
		"cancelled": func(result []byte) error { _, err := p.Decrypt(cancelled, value, nil, result); return err },
		"impossible value": func(result []byte) error {
			_, err := p.Decrypt(context.Background(), []byte("AAAA"), nil, result)
			return err
		},
		"buffer too small": func(result []byte) error {
			_, err := p.Decrypt(context.Background(), value, nil, result)
			return err
		},
	} {
		result := bytes.Repeat([]byte{0xAA}, 64)
		if name == "buffer too small" {
			result = result[:2]
		}
		if err := decrypt(result); err == nil {
			t.Errorf("%s: no error", name)
		}
		if !hkdfguard.IsZero(result) {
			t.Errorf("%s: the result was not zeroed: %x", name, result)
		}
	}
	if library.decryptCalls != 0 {
		t.Errorf("%d native calls", library.decryptCalls)
	}
}

func TestProvider_Decrypt_UnderAnotherAAD_IsAnAuthenticationFailure(t *testing.T) {
	p := openFake(t, &fakeLibrary{}, hkdfguard.AES256GCM)
	value := make([]byte, p.ValueBufferLength(5))
	n, _ := p.Encrypt(context.Background(), []byte("hello"), []byte("a"), value)

	_, err := p.Decrypt(context.Background(), value[:n], []byte("b"), make([]byte, 64))

	var nativeErr *Error
	if !errors.Is(err, hkdfguard.ErrAuthenticationFailed) || !errors.As(err, &nativeErr) || nativeErr.Status != errCiphertextAuthFailed {
		t.Errorf("error = %v", err)
	}
}

func TestProvider_AfterClose_RefusesCalls_WithErrClosed(t *testing.T) {
	p := openFake(t, &fakeLibrary{}, hkdfguard.AES256GCM)
	if err := p.Close(); err != nil || p.Close() != nil {
		t.Fatal("Close failed")
	}

	plaintext := []byte("x")
	if _, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, 64)); !errors.Is(err, hkdfguard.ErrClosed) || !hkdfguard.IsZero(plaintext) {
		t.Errorf("Encrypt = %v", err)
	}
	if _, err := p.Decrypt(context.Background(), make([]byte, 40), nil, make([]byte, 64)); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("Decrypt = %v", err)
	}
}

func TestProvider_AnEphemeralKey_IsReleasedAndZeroedOnce_AfterTheLastCall(t *testing.T) {
	library := &fakeLibrary{}
	blocked, unblock := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p := ephemeralFake(t, library)
	library.encryptHook = func(string, []byte) int32 {
		once.Do(func() { close(blocked); <-unblock })
		return statusOK
	}
	payload := bytes.Clone(p.payload)
	released := make(chan struct{})
	p.releaseFinished = func() { close(released) }

	done := make(chan error)
	go func() {
		_, err := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))
		done <- err
	}()
	<-blocked
	_ = p.Close()
	if len(library.releases()) != 0 {
		t.Fatal("the key was released under a call in flight")
	}
	close(unblock)
	if err := <-done; err != nil {
		t.Fatalf("the call in flight failed: %v", err)
	}
	<-released

	releases := library.releases()
	if len(releases) != 1 || !bytes.Equal(releases[0], payload) || !hkdfguard.IsZero(p.payload) {
		t.Errorf("%d releases; payload zeroed: %v", len(releases), hkdfguard.IsZero(p.payload))
	}
	_ = p.Close()
	if len(library.releases()) != 1 {
		t.Error("a second Close released again")
	}
}

func TestProvider_AKeyFile_IsNeverReleased(t *testing.T) {
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM)

	_ = p.Close()

	if len(library.releases()) != 0 {
		t.Error("a key file's session was released")
	}
}

func TestProvider_AFailedRelease_IsLoggedAndIgnored(t *testing.T) {
	logger, handler := newCapturingLogger()
	library := &fakeLibrary{releaseHook: func() int32 { return errInternalError }}
	p := ephemeralFake(t, library, WithLogger(logger))
	released := make(chan struct{})
	p.releaseFinished = func() { close(released) }

	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	<-released

	if !hkdfguard.IsZero(p.payload) || len(handler.records) == 0 {
		t.Errorf("payload zeroed: %v; %d records", hkdfguard.IsZero(p.payload), len(handler.records))
	}
}

func TestProvider_LogsEachStateChangeOnce(t *testing.T) {
	for _, c := range []struct {
		status  int32
		eventID int64
	}{
		{errSessionSuspended, 15},
		{errEncryptionLimitReached, 17},
		{errKeyRotationRequired, 18},
		{errPayloadExpired, 19},
	} {
		logger, handler := newCapturingLogger()
		library := &fakeLibrary{}
		p := openFake(t, library, hkdfguard.AES256GCM, WithLogger(logger))
		library.encryptHook = func(string, []byte) int32 { return c.status }

		for i := 0; i < 3; i++ {
			_, _ = p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))
		}

		if got := len(handler.withEventID(c.eventID)); got != 1 {
			t.Errorf("status %d: event %d logged %d times, want once", c.status, c.eventID, got)
		}
		algorithmByKeyFile.Delete("test.service\x00" + testKeyFile(t))
	}
}

func TestProvider_ASuspendedKey_LogsResumedOnce_AtTheNextSuccess_AndCanBeSuspendedAgain(t *testing.T) {
	logger, handler := newCapturingLogger()
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM, WithLogger(logger))
	encrypt := func() error {
		_, err := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))
		return err
	}

	library.encryptHook = func(string, []byte) int32 { return errSessionSuspended }
	if err := encrypt(); !errors.Is(err, hkdfguard.ErrKeyAccessSuspended) {
		t.Fatalf("error = %v", err)
	}
	library.encryptHook = nil
	_ = encrypt()
	_ = encrypt()
	library.encryptHook = func(string, []byte) int32 { return errSessionSuspended }
	_ = encrypt()

	if suspended, resumed := len(handler.withEventID(15)), len(handler.withEventID(16)); suspended != 2 || resumed != 1 {
		t.Errorf("suspended logged %d times, resumed %d; want 2 and 1", suspended, resumed)
	}
}

func TestProvider_APanickingLogger_NeverChangesTheResult(t *testing.T) {
	logger := slog.New(panickingHandler{})
	library := &fakeLibrary{}
	p := openFake(t, library, hkdfguard.AES256GCM, WithLogger(logger))
	library.encryptHook = func(string, []byte) int32 { return errSessionSuspended }

	_, err := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))
	library.encryptHook = nil
	_, err2 := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))

	if !errors.Is(err, hkdfguard.ErrKeyAccessSuspended) || err2 != nil {
		t.Errorf("errors = %v, %v", err, err2)
	}
}

type panickingHandler struct{}

func (panickingHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (panickingHandler) Handle(context.Context, slog.Record) error { panic("logger") }
func (h panickingHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h panickingHandler) WithGroup(string) slog.Handler           { return h }

func TestFactory_OpenKeyFile_ProbesWithTheOpenAAD_AndAnEmptyPlaintext(t *testing.T) {
	var probes []string
	library := &fakeLibrary{encryptHook: func(_ string, aad []byte) int32 { probes = append(probes, string(aad)); return statusOK }}

	openFake(t, library, hkdfguard.AES256GCM)

	if len(probes) != 1 || probes[0] != "HkdfGuard.Native:open" || len(library.lastPlaintext) != 0 {
		t.Errorf("probes = %q, plaintext %d bytes", probes, len(library.lastPlaintext))
	}
}

func TestFactory_OpenKeyFile_ReportsTheProbesRefusal(t *testing.T) {
	for status, sentinel := range map[int32]error{
		errFileNotFound:         fs.ErrNotExist,
		errFileAccessDenied:     fs.ErrPermission,
		errFileOutsideRoots:     fs.ErrPermission,
		errFileMalformed:        hkdfguard.ErrInvalidKeyFile,
		errAlgorithmUnsupported: hkdfguard.ErrUnsupported,
	} {
		library := &fakeLibrary{encryptHook: func(string, []byte) int32 { return status }}
		path := fmt.Sprintf("%s.%d", testKeyFile(t), -status)
		provider, err := fakeFactory(library).OpenKeyFile(context.Background(), "test.service", path, hkdfguard.AES256GCM)
		if provider != nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), path) {
			t.Errorf("status %d: OpenKeyFile = %v, %v", status, provider, err)
		}
		// A refused open doesn't claim the key file for its algorithm.
		library.encryptHook = nil
		if _, err := fakeFactory(library).OpenKeyFile(context.Background(), "test.service", path, hkdfguard.ChaCha20Poly1305); err != nil {
			t.Errorf("status %d: reopening under the other algorithm = %v", status, err)
		}
	}
}

func TestFactory_OpenKeyFile_RefusesBadArguments_WithoutLoadingTheLibrary(t *testing.T) {
	loads := 0
	f := NewFactory()
	f.load = func() (kmsLibrary, error) { loads++; return guarded{&fakeLibrary{}}, nil }
	ctx := context.Background()

	checks := []struct {
		service, path string
		algorithm     hkdfguard.AeadAlgorithm
		want          error
	}{
		{"", "/k", hkdfguard.AES256GCM, hkdfguard.ErrInvalidServiceName},
		{"bad..name", "/k", hkdfguard.AES256GCM, hkdfguard.ErrInvalidServiceName},
		{"test.service", "/k", hkdfguard.AeadAlgorithm(9), hkdfguard.ErrInvalidAlgorithm},
		{"test.service", "", hkdfguard.AES256GCM, fs.ErrInvalid},
		{"test.service", "relative/k", hkdfguard.AES256GCM, fs.ErrInvalid},
		{"test.service", "/k\x00x", hkdfguard.AES256GCM, fs.ErrInvalid},
		{"test.service", "relative\nk", hkdfguard.AES256GCM, fs.ErrInvalid},
	}
	for _, c := range checks {
		if _, err := f.OpenKeyFile(ctx, c.service, c.path, c.algorithm); !errors.Is(err, c.want) {
			t.Errorf("OpenKeyFile(%q, %q, %d) = %v, want %v", c.service, c.path, c.algorithm, err, c.want)
		} else if strings.ContainsAny(err.Error(), "\x00\n") {
			t.Errorf("OpenKeyFile(%q, %q): %q isn't escaped", c.service, c.path, err)
		}
	}
	if loads != 0 {
		t.Errorf("%d loads", loads)
	}
}

func TestFactory_OpenKeyFile_ChecksTheContextBeforeTheNativeCall(t *testing.T) {
	library := &fakeLibrary{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := fakeFactory(library).OpenKeyFile(ctx, "test.service", testKeyFile(t), hkdfguard.AES256GCM)

	if !errors.Is(err, context.Canceled) || library.encryptCalls != 0 {
		t.Errorf("error = %v after %d native calls", err, library.encryptCalls)
	}
}

func TestFactory_AKeyFile_KeepsTheAlgorithmItWasFirstOpenedWith(t *testing.T) {
	library := &fakeLibrary{}
	first := openFake(t, library, hkdfguard.AES256GCM)
	_ = first.Close()

	again, err := fakeFactory(library).OpenKeyFile(context.Background(), "test.service", testKeyFile(t), hkdfguard.AES256GCM)
	if err != nil {
		t.Fatalf("reopening under the same algorithm = %v", err)
	}
	_ = again.Close()

	calls := library.encryptCalls
	_, err = fakeFactory(library).OpenKeyFile(context.Background(), "test.service", testKeyFile(t), hkdfguard.ChaCha20Poly1305)
	if !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) || library.encryptCalls != calls {
		t.Errorf("opening under the other algorithm = %v after %d native calls", err, library.encryptCalls-calls)
	}

	// Another service's key file at the same path is another key.
	if p, err := fakeFactory(library).OpenKeyFile(context.Background(), "other.service", testKeyFile(t), hkdfguard.ChaCha20Poly1305); err != nil {
		t.Errorf("another service = %v", err)
	} else {
		_ = p.Close()
	}
}

func TestFactory_TheAlgorithmGuard_IgnoresCaseOnWindowsOnly(t *testing.T) {
	for _, c := range []struct {
		goos    string
		refused bool
	}{{"windows", true}, {"linux", false}, {"darwin", false}} {
		library := &fakeLibrary{}
		f := fakeFactory(library)
		f.goos = c.goos
		path := testKeyFile(t) + "." + c.goos
		p, err := f.OpenKeyFile(context.Background(), "test.service", path, hkdfguard.AES256GCM)
		if err != nil {
			t.Fatal(err)
		}
		_ = p.Close()

		_, err = f.OpenKeyFile(context.Background(), "test.service", strings.ToUpper(path), hkdfguard.ChaCha20Poly1305)
		if refused := errors.Is(err, hkdfguard.ErrInvalidAlgorithm); refused != c.refused {
			t.Errorf("%s: error = %v", c.goos, err)
		}
	}
}

func TestFactory_ConcurrentOpensUnderBothAlgorithms_LetOnlyOneWin(t *testing.T) {
	library := &fakeLibrary{}
	path := testKeyFile(t)
	var wg sync.WaitGroup
	results := make([]hkdfguard.AeadAlgorithm, 32)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			algorithm := hkdfguard.AeadAlgorithm(1 + i%2)
			if p, err := fakeFactory(library).OpenKeyFile(context.Background(), "test.service", path, algorithm); err == nil {
				results[i] = algorithm
				_ = p.Close()
			}
		}()
	}
	wg.Wait()

	opened := map[hkdfguard.AeadAlgorithm]bool{}
	for _, algorithm := range results {
		if algorithm != 0 {
			opened[algorithm] = true
		}
	}
	if len(opened) != 1 {
		t.Errorf("opened under %v", opened)
	}
}

func TestFactory_WithoutACapability_IsUnsupported_NamingTheVersion(t *testing.T) {
	ctx := context.Background()
	noAead := fakeFactory(withCaps(CapabilityWrapped | CapabilityHardening))
	noWrapped := fakeFactory(withCaps(CapabilityAead | CapabilityHardening))

	if _, err := noAead.OpenKeyFile(ctx, "test.service", testKeyFile(t), hkdfguard.AES256GCM); !errors.Is(err, hkdfguard.ErrUnsupported) || !strings.Contains(err.Error(), "0.9.4") {
		t.Errorf("OpenKeyFile = %v", err)
	}
	if _, err := noWrapped.CreateNativeEphemeral(ctx, "test.service", hkdfguard.AES256GCM); !errors.Is(err, hkdfguard.ErrUnsupported) || !strings.Contains(err.Error(), "0.9.4") {
		t.Errorf("CreateNativeEphemeral = %v", err)
	}
}

func TestFactory_CreateNativeEphemeral_ReportsAGenerateFailure(t *testing.T) {
	library := &fakeLibrary{generateHook: func(string) int32 { return errKEKNotFound }}

	provider, err := fakeFactory(library).CreateNativeEphemeral(context.Background(), "test.service", hkdfguard.AES256GCM)

	var nativeErr *Error
	if provider != nil || !errors.As(err, &nativeErr) || nativeErr.Status != errKEKNotFound || !strings.Contains(err.Error(), "hkdfguard provision") {
		t.Errorf("CreateNativeEphemeral = %v, %v", provider, err)
	}
}

func TestFactory_CreateNativeEphemeral_AFailedProbe_ReleasesTheKey(t *testing.T) {
	library := &fakeLibrary{encryptHook: func(string, []byte) int32 { return errSessionLimitReached }}

	provider, err := fakeFactory(library).CreateNativeEphemeral(context.Background(), "test.service", hkdfguard.AES256GCM)

	if provider != nil || err == nil || !strings.Contains(err.Error(), "max_wrapped_sessions") && !strings.Contains(err.Error(), "SessionMaxWrappedSessions") {
		t.Errorf("CreateNativeEphemeral = %v, %v", provider, err)
	}
	if releases := library.releases(); len(releases) != 1 || len(releases[0]) == 0 {
		t.Errorf("%d releases", len(releases))
	}
}

func TestFactory_TwoEphemeralKeys_AreDistinct(t *testing.T) {
	library := &fakeLibrary{}
	a, b := ephemeralFake(t, library), ephemeralFake(t, library)
	value := make([]byte, a.ValueBufferLength(1))
	n, _ := a.Encrypt(context.Background(), []byte("x"), nil, value)

	if bytes.Equal(a.payload, b.payload) {
		t.Fatal("two ephemeral keys share a payload")
	}
	if _, err := b.Decrypt(context.Background(), value[:n], nil, make([]byte, 8)); !errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
		t.Errorf("another key's Decrypt = %v", err)
	}
}

func TestFactory_CreateEphemeral_IsAManagedKey_NeedingNoLibrary(t *testing.T) {
	f := NewFactory()
	f.load = func() (kmsLibrary, error) { return nil, notInstalled("not here") }

	provider, err := f.CreateEphemeral(hkdfguard.ChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, native := provider.(*Provider); native || provider.Algorithm() != hkdfguard.ChaCha20Poly1305 {
		t.Errorf("provider = %T, %v", provider, provider.Algorithm())
	}
}

func TestProvider_ConcurrentCallsAndClose_AreRaceFree(t *testing.T) {
	library := &fakeLibrary{}
	p := ephemeralFake(t, library)
	released := make(chan struct{})
	p.releaseFinished = func() { close(released) }

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, err := p.Encrypt(context.Background(), []byte("x"), nil, make([]byte, 64))
				if err != nil && !errors.Is(err, hkdfguard.ErrClosed) {
					t.Error(err)
				}
			}
		}()
	}
	time.Sleep(time.Millisecond)
	_ = p.Close()
	wg.Wait()
	<-released
	if len(library.releases()) != 1 {
		t.Errorf("%d releases", len(library.releases()))
	}
}

// A failed native call leaves nothing in its output, whatever the library wrote there: the
// provider zeroes it rather than relying on the library to have left it clean.
func TestProvider_AFailedCall_LeavesItsOutputZeroed(t *testing.T) {
	for _, kind := range []string{"key file", "native ephemeral"} {
		t.Run(kind, func(t *testing.T) {
			library := &fakeLibrary{scribble: 0xAA}
			var p *Provider
			if kind == "key file" {
				p = openFake(t, library, hkdfguard.AES256GCM)
			} else {
				p = ephemeralFake(t, library)
			}
			value := make([]byte, p.ValueBufferLength(5))
			n, err := p.Encrypt(context.Background(), []byte("hello"), []byte("a"), value)
			if err != nil {
				t.Fatal(err)
			}
			library.encryptHook = func(string, []byte) int32 { return errProviderUnavailable }
			library.decryptHook = func(string) int32 { return errCiphertextAuthFailed }

			failedValue := make([]byte, p.ValueBufferLength(5))
			if _, err := p.Encrypt(context.Background(), []byte("hello"), []byte("a"), failedValue); err == nil {
				t.Fatal("encrypt succeeded")
			}
			if !bytes.Equal(failedValue, make([]byte, len(failedValue))) {
				t.Errorf("encrypt left %x", failedValue)
			}
			result := make([]byte, p.MaxPlaintextLength(n))
			if _, err := p.Decrypt(context.Background(), value[:n], []byte("a"), result); err == nil {
				t.Fatal("decrypt succeeded")
			}
			if !bytes.Equal(result, make([]byte, len(result))) {
				t.Errorf("decrypt left %x", result)
			}
		})
	}
}

// Close stops new calls at once, even while a call is in flight (review finding M3): the in-flight
// call completes, every later one fails with ErrClosed, and the ephemeral key is released when the
// in-flight call returns - not kept alive by overlapping traffic.
func TestProvider_Close_RefusesNewCalls_WhileACallIsInFlight(t *testing.T) {
	library := &fakeLibrary{}
	p := ephemeralFake(t, library)

	entered, unblock := make(chan struct{}), make(chan struct{})
	library.encryptHook = func(_ string, aad []byte) int32 {
		if string(aad) == "block" {
			close(entered)
			<-unblock
		}
		return statusOK
	}
	inFlight := make(chan error, 1)
	go func() {
		_, err := p.Encrypt(context.Background(), []byte("first"), []byte("block"), make([]byte, p.ValueBufferLength(5)))
		inFlight <- err
	}()
	<-entered

	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	value := make([]byte, p.ValueBufferLength(6))
	if n, err := p.Encrypt(context.Background(), []byte("second"), []byte("a"), value); !errors.Is(err, hkdfguard.ErrClosed) || n != 0 {
		t.Fatalf("Encrypt after Close, with a call in flight = %d, %v; want hkdfguard.ErrClosed", n, err)
	}
	if _, err := p.Decrypt(context.Background(), make([]byte, hkdfguard.AeadMinValueLength), []byte("a"), make([]byte, 64)); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Fatalf("Decrypt after Close, with a call in flight = %v; want hkdfguard.ErrClosed", err)
	}
	library.mu.Lock()
	releasedEarly := len(library.released)
	library.mu.Unlock()
	if releasedEarly != 0 {
		t.Fatal("the key was released while a call was in flight")
	}

	close(unblock)
	if err := <-inFlight; err != nil {
		t.Fatalf("the call in flight = %v; want it to complete", err)
	}
	library.mu.Lock()
	defer library.mu.Unlock()
	if len(library.released) != 1 {
		t.Fatalf("released %d times once the call in flight returned; want 1", len(library.released))
	}
}

// Close racing many concurrent callers: nothing enters once Close has returned, and the key is
// released exactly once.
func TestProvider_Close_UnderSteadyTraffic_ReleasesOnce(t *testing.T) {
	library := &fakeLibrary{}
	p := ephemeralFake(t, library)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var afterClose atomic.Int64
	var closed atomic.Bool
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value := make([]byte, p.ValueBufferLength(5))
			for {
				select {
				case <-stop:
					return
				default:
				}
				wasClosed := closed.Load()
				if _, err := p.Encrypt(context.Background(), []byte("hello"), []byte("a"), value); err == nil && wasClosed {
					afterClose.Add(1)
				}
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	_ = p.Close()
	closed.Store(true)
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()

	if n := afterClose.Load(); n != 0 {
		t.Errorf("%d calls that began after Close returned succeeded", n)
	}
	library.mu.Lock()
	defer library.mu.Unlock()
	if len(library.released) != 1 {
		t.Errorf("released %d times; want 1", len(library.released))
	}
}

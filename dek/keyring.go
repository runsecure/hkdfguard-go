package dek

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel/trace"
)

var (
	// ErrDuplicateVersion reports an Add for a version that is already registered.
	ErrDuplicateVersion = errors.New("dek: a key is already registered for this version")

	// ErrVersionOutOfRange reports a version outside the 32-bit range every port shares.
	ErrVersionOutOfRange = errors.New("dek: key version out of range")

	// ErrInvalidProtectorName reports a protector name that is empty, not valid UTF-8, or reserved
	// for protected caches.
	ErrInvalidProtectorName = errors.New("dek: invalid protector name")
)

// KeyRing tracks data encryption keys by version for highly concurrent workloads. Get is served
// from a lock-free map, so the hot read path never blocks (and records telemetry only on a miss);
// Add is serialized, since keys are registered only at startup and rotation.
//
// The highest registered version is the current one, automatically - there is no separate call to
// designate it, so it can never fall out of sync with what is registered. Versions are 32-bit, the
// range every port shares.
//
// The ring owns every key added to it: Close closes each one that is an io.Closer (a Key closes its
// provider: a managed key zeroes its DEK, a native ephemeral key ends its native session).
//
// A ring built with ephemeral keys also rotates its encryption key on a schedule (see
// Config.EphemeralKeyRotation): every interval it creates a fresh ephemeral key and adds it at
// CurrentVersion + 1, so every later Encrypt uses it. It also rotates early, with or without the
// schedule, when an Encrypt under its current ephemeral key fails with
// hkdfguard.ErrEncryptionLimitReached - the key's budget, or the native policy's
// encrypt_max_age_seconds: that Encrypt still fails, and one rotation starts in the background, at
// most once a minute. A superseded ephemeral key stays registered for the retention, so values
// encrypted under it still decrypt for that long; then a later rotation closes and removes it. Keys
// from key files never rotate or retire, and Build refuses a rotating ring with a key file above
// every ephemeral version, which rotation would supersede.
//
// AddRotationCallback tells a cache each time a version supersedes the current one, so it can
// re-encrypt what it holds while the old key still decrypts.
type KeyRing struct {
	formatProvider hkdfguard.EncryptedFormatProvider

	keys    sync.Map            // int -> hkdfguard.DataEncryptionKey
	current atomic.Pointer[int] // nil until a key is added
	addMu   sync.Mutex          // serializes Add, retirement and Close
	closed  bool                // guarded by addMu

	rotation *rotation // nil when this ring has no ephemeral keys

	callbacksMu  sync.Mutex
	callbacks    map[uint64]func(int)
	nextCallback uint64
}

var (
	_ hkdfguard.KeyRing          = (*KeyRing)(nil)
	_ hkdfguard.RotationNotifier = (*KeyRing)(nil)
)

// NewKeyRing returns an empty ring whose protectors format values with formatProvider (a
// DefaultFormatProvider when nil).
func NewKeyRing(formatProvider hkdfguard.EncryptedFormatProvider) *KeyRing {
	if formatProvider == nil {
		formatProvider = NewDefaultFormatProvider()
	}
	return &KeyRing{formatProvider: formatProvider}
}

// CurrentVersion is the version new values are encrypted under - the highest registered - or
// hkdfguard.ErrNoCurrentKey before any key is added.
func (r *KeyRing) CurrentVersion() (int, error) {
	if current := r.current.Load(); current != nil {
		return *current, nil
	}
	return 0, hkdfguard.ErrNoCurrentKey
}

// Add registers key for version. A version higher than every one registered so far becomes the
// current version. On success the ring owns key; on failure ownership stays with the caller.
func (r *KeyRing) Add(ctx context.Context, version int, key hkdfguard.DataEncryptionKey) error {
	telemetry := diagnostics.DataProtection
	_, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionKeyRingAdd)
	defer span.End()

	r.addMu.Lock()
	superseded, err := r.addLocked(version, key)
	r.addMu.Unlock()
	if err != nil {
		diagnostics.RecordError(span, err)
		return err
	}
	current, _ := r.CurrentVersion()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionKeyRingAdd,
		diagnostics.AttrKeyVersion.Int(version), diagnostics.AttrKeyRingBecameCurrent.Bool(current == version))

	// Outside the lock, so a callback can use the ring. A rotation retires keys only after its Add
	// returns, so every callback has finished while the superseded key still decrypts.
	if superseded {
		r.notifyRotated(version)
	}
	return nil
}

// AddRotationCallback registers onRotated, called synchronously with the new current version each
// time an Add supersedes the current version - a scheduled or early rotation, or a caller adding a
// higher version - after it is current and before any key is retired. A panicking callback is
// ignored. The ring holds onRotated until remove is called; a registrant that must stay
// collectable should capture itself weakly.
func (r *KeyRing) AddRotationCallback(onRotated func(version int)) (remove func()) {
	if onRotated == nil {
		return func() {}
	}
	r.callbacksMu.Lock()
	defer r.callbacksMu.Unlock()
	if r.callbacks == nil {
		r.callbacks = map[uint64]func(int){}
	}
	id := r.nextCallback
	r.nextCallback++
	r.callbacks[id] = onRotated
	return func() {
		r.callbacksMu.Lock()
		defer r.callbacksMu.Unlock()
		delete(r.callbacks, id)
	}
}

func (r *KeyRing) notifyRotated(version int) {
	r.callbacksMu.Lock()
	callbacks := make([]func(int), 0, len(r.callbacks))
	for _, callback := range r.callbacks {
		callbacks = append(callbacks, callback)
	}
	r.callbacksMu.Unlock()
	for _, callback := range callbacks {
		quietly(func() { callback(version) })
	}
}

// quietly runs code the application supplies - a callback, a logger - so that a panic from it can
// never stop a rotation or decide what happens to a key.
func quietly(f func()) {
	defer func() { _ = recover() }()
	f()
}

func (r *KeyRing) addLocked(version int, key hkdfguard.DataEncryptionKey) (superseded bool, err error) {
	switch {
	case r.closed:
		return false, hkdfguard.ErrClosed
	case key == nil:
		return false, errors.New("dek: a key is required")
	case version < math.MinInt32 || version > math.MaxInt32:
		return false, fmt.Errorf("%w: %d is not a 32-bit version", ErrVersionOutOfRange, version)
	}
	if _, loaded := r.keys.LoadOrStore(version, key); loaded {
		return false, fmt.Errorf("%w: version %d", ErrDuplicateVersion, version)
	}
	if current := r.current.Load(); current == nil || version > *current {
		r.current.Store(&version)
		return current != nil, nil
	}
	return false, nil
}

// Get returns the key registered for version, or an error wrapping hkdfguard.ErrKeyNotFound: it
// was never added, or was a superseded ephemeral key whose retention ran out.
func (r *KeyRing) Get(ctx context.Context, version int) (hkdfguard.DataEncryptionKey, error) {
	if key, ok := r.keys.Load(version); ok {
		return key.(hkdfguard.DataEncryptionKey), nil
	}

	_, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionKeyRingGet)
	defer span.End()
	err := fmt.Errorf("%w: version %d", hkdfguard.ErrKeyNotFound, version)
	diagnostics.RecordError(span, err)
	return nil, err
}

// TryGet returns the key registered for version, and false on a miss - for the hot path, where a
// routine miss should cost neither an error nor telemetry.
func (r *KeyRing) TryGet(_ context.Context, version int) (hkdfguard.DataEncryptionKey, bool) {
	key, ok := r.keys.Load(version)
	if !ok {
		return nil, false
	}
	return key.(hkdfguard.DataEncryptionKey), true
}

// Current returns the current version together with its key.
func (r *KeyRing) Current(ctx context.Context) (int, hkdfguard.DataEncryptionKey, error) {
	version, err := r.CurrentVersion()
	if err == nil {
		var key hkdfguard.DataEncryptionKey
		if key, err = r.Get(ctx, version); err == nil {
			return version, key, nil
		}
	}

	_, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionKeyRingGetCurrent)
	defer span.End()
	diagnostics.RecordError(span, err)
	return 0, nil, err
}

// CreateProtector returns a hkdfguard.DataProtector bound to this ring, using name (as UTF-8) as
// the Additional Authenticated Data of every value it protects. Encrypt resolves the current
// version on every call, so it follows rotation; Decrypt uses whichever version the value names.
//
// hkdfguard.ConfigurationPurpose(key) names the protector encrypted configuration reads a key
// with, which is how pipeline-protected values decrypt; that sharing is intended. The name must be
// non-empty valid UTF-8 and must not start with hkdfguard.CacheAADPrefix, whose AADs belong to
// protected caches.
func (r *KeyRing) CreateProtector(name string) (hkdfguard.DataProtector, error) {
	switch {
	case name == "":
		return nil, fmt.Errorf("%w: a protector name is required - an empty purpose binds nothing", ErrInvalidProtectorName)
	case !utf8.ValidString(name):
		return nil, fmt.Errorf("%w: the name is not valid UTF-8", ErrInvalidProtectorName)
	case strings.HasPrefix(name, hkdfguard.CacheAADPrefix):
		return nil, fmt.Errorf("%w: names starting with '%s' are reserved for protected caches", ErrInvalidProtectorName, hkdfguard.CacheAADPrefix)
	}
	return &protector{name: name, aad: []byte(name), ring: r}, nil
}

// EphemeralKeyRotationInterval is how often this ring adds a fresh ephemeral key, and false when
// it has no schedule. A ring with ephemeral keys still rotates early without one.
func (r *KeyRing) EphemeralKeyRotationInterval() (time.Duration, bool) {
	if r.rotation == nil || r.rotation.interval == 0 {
		return 0, false
	}
	return r.rotation.interval, true
}

// Close stops any rotation - waiting for one in flight - then closes every registered key that is
// an io.Closer. Keys stay registered, so a later operation fails with the key's own
// hkdfguard.ErrClosed; a later Add fails too. Safe to call more than once.
func (r *KeyRing) Close() error {
	r.addMu.Lock()
	alreadyClosed := r.closed
	r.closed = true
	r.addMu.Unlock()
	if alreadyClosed {
		return nil
	}

	if r.rotation != nil {
		r.rotation.stop()
	}

	var errs []error
	r.keys.Range(func(_, key any) bool {
		if closer, ok := key.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		return true
	})
	return errors.Join(errs...)
}

// remove deletes version from the ring and closes its key - retirement. It reports whether a key
// was removed.
func (r *KeyRing) remove(version int) (bool, error) {
	r.addMu.Lock()
	defer r.addMu.Unlock()
	if r.closed {
		return false, nil
	}

	key, ok := r.keys.LoadAndDelete(version)
	if !ok {
		return false, nil
	}
	if closer, ok := key.(io.Closer); ok {
		return true, closer.Close()
	}
	return true, nil
}

// --- Rotation -----------------------------------------------------------------------------------

// DefaultEarlyRotationMinimumGap is the least time between two early rotations' starts.
const DefaultEarlyRotationMinimumGap = time.Minute

// rotation is a ring's ephemeral key rotation: on a schedule (interval > 0), and early, when the
// current ephemeral key can no longer encrypt. One rotation runs at a time, whatever started it
// (gate); the retention bookkeeping is the rotation's alone.
type rotation struct {
	ring      *KeyRing
	interval  time.Duration // 0: no schedule
	retention time.Duration // 0: never retire
	createKey func(context.Context, hkdfguard.AeadAlgorithm) (*Key, error)
	algorithm hkdfguard.AeadAlgorithm // for a rotation whose current key says none
	logger    *slog.Logger

	gate         sync.Mutex
	ephemeral    map[int]bool
	supersededAt map[int]time.Time // monotonic, so a wall-clock jump can't retire early or never

	// Early rotation: at most one in flight, at most one start per minGap, none once stopped.
	earlyMu      sync.Mutex
	stopped      bool
	earlyRunning bool
	earlyStarted bool
	lastEarly    time.Time
	minGap       time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	afterRotate func() // test hook: called after each rotation attempt
}

// configureRotation makes r rotate ephemeral keys: early always, and every interval when interval
// is positive. ticks, when non-nil, replaces the ticker (tests drive rotations with it).
func (r *KeyRing) configureRotation(interval, retention time.Duration, ephemeral []int, algorithm hkdfguard.AeadAlgorithm,
	createKey func(context.Context, hkdfguard.AeadAlgorithm) (*Key, error), logger *slog.Logger,
	ticks <-chan time.Time, afterRotate func()) {

	ctx, cancel := context.WithCancel(context.Background())
	rot := &rotation{
		ring: r, interval: interval, retention: retention, createKey: createKey, algorithm: algorithm, logger: logger,
		ephemeral: map[int]bool{}, supersededAt: map[int]time.Time{}, minGap: DefaultEarlyRotationMinimumGap,
		ctx: ctx, cancel: cancel, afterRotate: afterRotate,
	}
	r.rotation = rot
	for _, v := range ephemeral {
		rot.track(v)
	}
	if interval <= 0 && ticks == nil {
		return
	}

	var ticker *time.Ticker
	if ticks == nil {
		ticker = time.NewTicker(interval)
		ticks = ticker.C
	}
	rot.wg.Add(1)
	go func() {
		defer rot.wg.Done()
		if ticker != nil {
			defer ticker.Stop()
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				rot.rotate(ctx, diagnostics.TriggerSchedule, nil)
				if rot.afterRotate != nil {
					rot.afterRotate()
				}
			}
		}
	}()
}

// track records version as ephemeral and has its key report when it can no longer encrypt.
func (rot *rotation) track(version int) {
	rot.ephemeral[version] = true
	if key, ok := rot.ring.keys.Load(version); ok {
		if k, ok := key.(*Key); ok {
			report := func(err error) { rot.reportLimit(version, err) }
			k.onLimit.Store(&report)
		}
	}
}

// reportLimit is an ephemeral key's report that an Encrypt under it failed with
// hkdfguard.ErrEncryptionLimitReached. If it is still the current version, one early rotation
// starts in the background - the failing Encrypt never waits for it, since creating a native key
// is a KEK operation - unless one is running or one started within minGap.
func (rot *rotation) reportLimit(version int, reason error) {
	if current, err := rot.ring.CurrentVersion(); err != nil || current != version {
		return
	}
	rot.earlyMu.Lock()
	defer rot.earlyMu.Unlock()
	now := time.Now()
	if rot.stopped || rot.earlyRunning || (rot.earlyStarted && now.Sub(rot.lastEarly) < rot.minGap) {
		return
	}
	rot.earlyRunning, rot.earlyStarted, rot.lastEarly = true, true, now
	rot.wg.Add(1)
	go func() {
		defer rot.wg.Done()
		defer func() {
			rot.earlyMu.Lock()
			rot.earlyRunning = false
			rot.earlyMu.Unlock()
		}()
		rot.rotate(rot.ctx, diagnostics.TriggerLimit, &earlyReport{version: version, reason: reason})
		if rot.afterRotate != nil {
			rot.afterRotate()
		}
	}()
}

type earlyReport struct {
	version int
	reason  error
}

func (rot *rotation) stop() {
	rot.earlyMu.Lock()
	rot.stopped = true
	rot.earlyMu.Unlock()
	rot.cancel()
	rot.wg.Wait()
}

// rotate creates a fresh key, with the current key's algorithm, and adds it at CurrentVersion + 1,
// then retires every ephemeral key whose retention has run out. A failure - the factory failing,
// the next version taken, versions exhausted - is recorded and logged, the current key stays in
// use, and the next report or interval tries again. An early rotation for a version no longer
// current does nothing. It reports whether a new key became current.
func (rot *rotation) rotate(ctx context.Context, trigger string, early *earlyReport) bool {
	rot.gate.Lock()
	defer rot.gate.Unlock()

	current, err := rot.ring.CurrentVersion()
	if early != nil && (err != nil || current != early.version) {
		return false
	}

	ctx, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionKeyRingRotateEphemeral,
		trace.WithAttributes(diagnostics.AttrTrigger.String(trigger)))
	defer span.End()

	if early != nil {
		quietly(func() { diagnostics.EphemeralKeyRotationStarted(ctx, rot.logger, current, early.reason.Error()) })
	}
	if err == nil && current == math.MaxInt32 {
		err = fmt.Errorf("%w: version %d is current, so there is no higher version to rotate to; the current key stays in use", ErrVersionOutOfRange, current)
	}
	if err != nil {
		diagnostics.RecordError(span, err)
		quietly(func() { diagnostics.EphemeralKeyRotationFailed(ctx, rot.logger, current, err) })
		return false
	}

	// The algorithm belongs to the key: a rotation keeps the one its version had.
	algorithm := rot.algorithm
	if key, ok := rot.ring.TryGet(ctx, current); ok {
		algorithm = key.Algorithm()
	}

	next := current + 1
	key, err := rot.createKey(ctx, algorithm)
	if err == nil {
		if err = rot.ring.Add(ctx, next, key); err != nil {
			_ = key.Close() // not added, so not owned by the ring
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return false // shutdown
		}
		diagnostics.RecordError(span, err)
		quietly(func() { diagnostics.EphemeralKeyRotationFailed(ctx, rot.logger, current, err) })
		return false
	}

	rot.track(next)
	span.SetAttributes(diagnostics.AttrKeyVersion.Int(next))
	quietly(func() { diagnostics.EphemeralKeyRotated(ctx, rot.logger, next) })

	rot.retire(ctx, time.Now())
	return true
}

// retire removes and closes every ephemeral key that stopped being current at least the retention
// ago. A key is first seen as superseded by the rotation after the one that replaced it, so it is
// kept for at least the retention - never less. Key-file versions are never touched. Callers hold
// the gate.
func (rot *rotation) retire(ctx context.Context, now time.Time) {
	if rot.retention <= 0 {
		return
	}

	current, _ := rot.ring.CurrentVersion()
	for version := range rot.ephemeral {
		if _, seen := rot.supersededAt[version]; version != current && !seen {
			rot.supersededAt[version] = now
		}
	}

	for version, since := range rot.supersededAt {
		if version == current || now.Sub(since) < rot.retention {
			continue
		}
		delete(rot.supersededAt, version)
		delete(rot.ephemeral, version)

		removed, err := rot.ring.remove(version)
		switch {
		case err != nil:
			// Already out of the ring; a failure to release it must not stop the rotation.
			quietly(func() { diagnostics.EphemeralKeyRetirementFailed(ctx, rot.logger, version, err) })
		case removed:
			quietly(func() { diagnostics.EphemeralKeyRetired(ctx, rot.logger, version) })
		}
	}
}

// --- Protector ----------------------------------------------------------------------------------

// protector is the KeyRing's hkdfguard.DataProtector. Only CreateProtector makes one, so every
// instance is bound to a real ring.
type protector struct {
	name string
	aad  []byte
	ring *KeyRing
}

// Encrypt encrypts plaintext under the ring's current key and formats the result. plaintext is
// not zeroed: the caller owns it (the copy made here is zeroed).
func (p *protector) Encrypt(ctx context.Context, plaintext []byte) (string, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionProtectorEncrypt)
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionProtectorEncrypt,
		diagnostics.AttrName.String(p.name), diagnostics.AttrPlaintextLength.Int(len(plaintext)))

	version, key, err := p.ring.Current(ctx)
	if err != nil {
		return "", recordError(span, err)
	}

	// The key zeroes what it encrypts; the caller's plaintext is theirs to keep.
	scratch := make([]byte, len(plaintext))
	copy(scratch, plaintext)
	ciphertext, err := key.Encrypt(ctx, scratch, p.aad)
	hkdfguard.Wipe(scratch)
	if err != nil {
		return "", recordError(span, err)
	}

	formatted, err := p.ring.formatProvider.Format(ctx, hkdfguard.KeyTrackingValue{KeyVersion: version, Value: ciphertext})
	if err != nil {
		return "", recordError(span, err)
	}
	return formatted, nil
}

// Decrypt parses encrypted and decrypts it, under whichever version it names, into result,
// returning the number of bytes written. Size result with MaxDecryptedLength.
func (p *protector) Decrypt(ctx context.Context, encrypted string, result []byte) (int, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionProtectorDecrypt)
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionProtectorDecrypt,
		diagnostics.AttrName.String(p.name), diagnostics.AttrEncryptedLength.Int(len(encrypted)))

	value, err := p.ring.formatProvider.Parse(ctx, encrypted)
	if err != nil {
		return 0, recordError(span, err)
	}
	key, err := p.ring.Get(ctx, value.KeyVersion)
	if err != nil {
		return 0, recordError(span, err)
	}
	n, err := key.Decrypt(ctx, value.Value, p.aad, result)
	if err != nil {
		return 0, recordError(span, err)
	}
	return n, nil
}

// MaxDecryptedLength is an upper bound on how many bytes Decrypt will write for encrypted.
func (p *protector) MaxDecryptedLength(ctx context.Context, encrypted string) (int, error) {
	return p.ring.formatProvider.MaxDecryptedLength(ctx, encrypted)
}

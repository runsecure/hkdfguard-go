package cache

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"weak"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel/metric"
)

// Option configures a Cache or ReadOnlyCache.
type Option func(*options)

type options struct {
	logger *slog.Logger
	source Source
}

// WithLogger sets where a cache logs each failed operation - an Add or AddOrUpdate that fails, a
// stored value that fails to decrypt, a Source fetch that fails - and, while sensitive logging is
// enabled (diagnostics.Cache), each Add, AddOrUpdate or Source fetch that completes, by name.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.logger = logger }
}

// WithSource sets a Source a Cache consults when a name it is asked for isn't stored yet. A value
// fetched from it whose key has been retired is fetched again; a value stored with Add or
// AddOrUpdate never is - it is the application's, which the Source may not hold, or hold
// differently - so one whose key retired fails with hkdfguard.ErrKeyNotFound until it is stored
// again, as in a cache without a Source.
func WithSource(source Source) Option {
	return func(o *options) { o.source = source }
}

// Cache is the read/write hkdfguard.ProtectedCache. Add uses an atomic insert, so a duplicate name
// is rejected even under concurrent callers; AddOrUpdate and Decrypt are lock-free. The KeyRing
// is the caller's: the cache never closes keys. When the ring is a hkdfguard.RotationNotifier (a
// dek.KeyRing is), every value is re-encrypted under the new key each time the ring rotates, while
// the old key still decrypts, so values outlive the retirement of the key they were stored under.
// Safe for concurrent use.
type Cache struct {
	store  store
	logger *slog.Logger
}

var _ hkdfguard.ProtectedCache = (*Cache)(nil)

// New returns an empty Cache that encrypts through ring. If ring is a hkdfguard.RotationNotifier,
// the cache registers for its rotations; the registration holds the cache only weakly and is
// removed once the cache is garbage collected.
func New(ring hkdfguard.KeyRing, opts ...Option) *Cache {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	c := &Cache{store: store{ring: ring, source: o.source, logger: o.logger}, logger: o.logger}
	if notifier, ok := ring.(hkdfguard.RotationNotifier); ok {
		cache := weak.Make(c)
		remove := notifier.AddRotationCallback(func(int) {
			if c := cache.Value(); c != nil {
				c.reEncryptAfterRotation(context.Background())
			}
		})
		runtime.AddCleanup(c, func(remove func()) { remove() }, remove)
	}
	return c
}

// reEncryptAfterRotation re-encrypts every value under an earlier, still registered key under the
// ring's current one: a diagnostics.SpanCacheReEncrypt span, counted in
// diagnostics.CacheOperations. A value that fails keeps its old key - and fails with
// hkdfguard.ErrKeyNotFound once that key retires; each failure is recorded and logged, never
// quoting a name.
func (c *Cache) reEncryptAfterRotation(ctx context.Context) {
	telemetry := diagnostics.Cache
	ctx, span := telemetry.Start(ctx, diagnostics.SpanCacheReEncrypt)
	defer span.End()

	failures := c.store.reEncryptUnderCurrentKey(ctx)
	for _, failure := range failures {
		logged := telemetry.LoggedError(failure.err, failure.name)
		diagnostics.RecordError(span, logged)
		diagnostics.OperationFailed(ctx, c.logger, diagnostics.SpanCacheReEncrypt, logged)
	}
	result := diagnostics.ResultSuccess
	if len(failures) > 0 {
		result = diagnostics.ResultError
	}
	diagnostics.CacheOperations().Add(ctx, 1, metric.WithAttributes(
		diagnostics.AttrOperationName.String(diagnostics.SpanCacheReEncrypt), diagnostics.AttrResult.String(result)))
}

// Add encrypts plaintext and stores it under name. plaintext is zeroed, whether or not it
// succeeds. A value already stored under name (in any ASCII case) fails with an error wrapping
// hkdfguard.ErrAlreadyExists; an empty value with ErrEmptyValue.
func (c *Cache) Add(ctx context.Context, name string, plaintext []byte) error {
	key := matchKey(name)
	// Checked before encrypting, so a duplicate costs no encryption from the key's budget; the
	// atomic insert below still decides between concurrent Adds of one name.
	exists := func() error {
		if _, loaded := c.store.entries.Load(key); loaded {
			return errAlreadyAdded()
		}
		return nil
	}
	return c.write(ctx, diagnostics.SpanCacheAdd, name, plaintext, exists, func(entry *hkdfguard.KeyTrackingValue) error {
		if _, loaded := c.store.entries.LoadOrStore(key, entry); loaded {
			return errAlreadyAdded()
		}
		c.store.added.Store(key, struct{}{})
		return nil
	})
}

// errAlreadyAdded reports a duplicate Add. It never quotes the name: failures are logged and
// traced whether or not sensitive logging is on, and a name is logged only while it is.
func errAlreadyAdded() error {
	return fmt.Errorf("%w: an item with this name has already been added", hkdfguard.ErrAlreadyExists)
}

// AddOrUpdate encrypts plaintext and stores it under name, replacing any value already stored
// there. plaintext is zeroed, whether or not it succeeds.
func (c *Cache) AddOrUpdate(ctx context.Context, name string, plaintext []byte) error {
	return c.write(ctx, diagnostics.SpanCacheAddOrUpdate, name, plaintext, nil, func(entry *hkdfguard.KeyTrackingValue) error {
		key := matchKey(name)
		c.store.entries.Store(key, entry)
		c.store.added.Store(key, struct{}{})
		return nil
	})
}

// write encrypts plaintext for name and hands the entry to put, recording the operation's
// telemetry. check, when set, runs first: an error from it fails the write without encrypting.
// plaintext is zeroed, whatever the outcome.
func (c *Cache) write(ctx context.Context, operation, name string, plaintext []byte, check func() error, put func(*hkdfguard.KeyTrackingValue) error) error {
	telemetry := diagnostics.Cache
	ctx, span := telemetry.Start(ctx, operation)
	defer span.End()
	telemetry.LogSensitiveOperation(span, operation, diagnostics.AttrName.String(name), diagnostics.AttrPlaintextLength.Int(len(plaintext)))

	var err error
	if check != nil {
		err = check()
	}
	if err != nil {
		hkdfguard.Wipe(plaintext) // encrypt, which would have zeroed it, never runs
	} else {
		var entry *hkdfguard.KeyTrackingValue
		if entry, err = c.store.encrypt(ctx, name, plaintext); err == nil {
			err = put(entry)
		}
	}

	result := diagnostics.ResultSuccess
	if err != nil {
		result = diagnostics.ResultError
		logged := telemetry.LoggedError(err, name)
		diagnostics.RecordError(span, logged)
		diagnostics.OperationFailed(ctx, c.logger, operation, logged)
	} else if telemetry.SensitiveLoggingEnabled() {
		// Only once it has: a record that says "completed" must not precede the outcome.
		diagnostics.SensitiveOperationLogged(ctx, c.logger, operation, name)
	}
	diagnostics.CacheOperations().Add(ctx, 1, metric.WithAttributes(
		diagnostics.AttrOperationName.String(operation), diagnostics.AttrResult.String(result)))
	return err
}

// Decrypt decrypts the value stored under name into result and returns the number of bytes
// written, or 0 (and a nil error) if nothing is stored under name. Size result with
// MaxDecryptedLength.
func (c *Cache) Decrypt(ctx context.Context, name string, result []byte) (int, error) {
	return c.store.decrypt(ctx, name, result)
}

// MaxDecryptedLength is an upper bound on how many bytes Decrypt will write for name; ok is false
// if nothing is stored under it.
func (c *Cache) MaxDecryptedLength(ctx context.Context, name string) (int, bool, error) {
	return c.store.maxDecryptedLength(ctx, name)
}

// ReadOnlyCache is a hkdfguard.ProtectedReadOnlyCache filled only from its Source: each name is
// fetched the first time it is asked for, encrypted, and served from the cache after that. It is
// the building block for caches backed by an external secret store - the backend implements
// Source, and encryption, name binding and telemetry stay here. Concurrent lookups of the same
// uncached name share one fetch, made with the context of the lookup that started it: a lookup
// whose own context ends stops waiting, and one whose shared fetch failed only because the
// starter's context ended starts a new fetch. A name the Source lacks isn't remembered, so it is
// fetched again on the next request. Safe for concurrent use.
type ReadOnlyCache struct {
	store store
}

var _ hkdfguard.ProtectedReadOnlyCache = (*ReadOnlyCache)(nil)

// NewReadOnly returns a ReadOnlyCache that encrypts through ring what source supplies. WithLogger
// sets where it logs; source is its Source, and a WithSource option is ignored.
func NewReadOnly(ring hkdfguard.KeyRing, source Source, opts ...Option) *ReadOnlyCache {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return &ReadOnlyCache{store: store{ring: ring, source: source, logger: o.logger}}
}

// Decrypt decrypts the value for name into result - fetching it from the Source first if it isn't
// cached yet - and returns the number of bytes written, or 0 if neither has it.
func (c *ReadOnlyCache) Decrypt(ctx context.Context, name string, result []byte) (int, error) {
	return c.store.decrypt(ctx, name, result)
}

// MaxDecryptedLength is an upper bound on how many bytes Decrypt will write for name, fetching it
// from the Source first if needed; ok is false if neither has it.
func (c *ReadOnlyCache) MaxDecryptedLength(ctx context.Context, name string) (int, bool, error) {
	return c.store.maxDecryptedLength(ctx, name)
}

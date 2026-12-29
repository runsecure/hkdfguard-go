package pipelineagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/diagnostics"
)

const (
	// DefaultToolPath is where the native library's documentation installs hkdfguard-pipeline.
	DefaultToolPath = "/usr/local/bin/hkdfguard-pipeline"

	// DefaultLifetime is how long an agent lives when Options.Lifetime is 0.
	DefaultLifetime = time.Hour

	// MinLifetime and MaxLifetime bound both an agent's lifetime and an envelope's.
	MinLifetime = time.Minute
	MaxLifetime = 24 * time.Hour

	// MaxPlaintextLength is the largest value the tool encrypts. The format provider's own limit is
	// usually far lower: about 3 KB for dek.NewDefaultFormatProvider's.
	MaxPlaintextLength = 1 << 20
)

const (
	// agentVariable is the name start prints the agent's socket under.
	agentVariable = "HKDFGUARD_PIPELINE_AGENT"

	// How long start and stop may take. Neither is cut short by a caller's context (see Start).
	startTimeout = 60 * time.Second
	stopTimeout  = 30 * time.Second
)

// ErrInvalidArgument reports options the tool isn't run with.
var ErrInvalidArgument = errors.New("pipelineagent: invalid argument")

// Options are what an agent is started with. All of it is fixed for the agent's life.
type Options struct {
	// ServiceName is the native service whose hosts receive the DEK. Required.
	ServiceName string

	// HostsFile is the hosts.toml naming each host the DEK may be sealed to, with its pinned
	// delivery key fingerprint. Required. Keep it in the repository, changed only through review: it
	// decides who can read the release. The tool refuses one that anyone but this user or root can
	// change.
	HostsFile string

	// KeyVersion is stamped on every value: the version each host registers the DEK's key file
	// under. 0 to 2^31-1.
	KeyVersion int

	// Algorithm is the one algorithm the DEK is used with: the one each host must configure for its
	// key file. Required.
	Algorithm hkdfguard.AeadAlgorithm

	// FormatProvider is the one the hosts read values with. Every value the tool returns is parsed
	// with it, so one no host could read - one over its length limit - fails here instead. nil is
	// dek.NewDefaultFormatProvider.
	FormatProvider hkdfguard.EncryptedFormatProvider

	// ToolPath is the full path of hkdfguard-pipeline; "" is DefaultToolPath. It is never looked up
	// on PATH, since whatever runs is given the secrets.
	ToolPath string

	// AgentFolder is an existing folder for the agent's socket, that only this user or root can
	// change, all the way up. "" is $XDG_RUNTIME_DIR.
	AgentFolder string

	// Lifetime is how long the agent may live before it wipes the DEK and ends by itself: whole
	// seconds, MinLifetime to MaxLifetime. 0 is DefaultLifetime.
	Lifetime time.Duration
}

// Agent is a running hkdfguard-pipeline agent, holding one DEK. It is safe for concurrent use.
type Agent struct {
	tool           string
	socket         string
	keyVersion     int
	algorithm      hkdfguard.AeadAlgorithm
	formatProvider hkdfguard.EncryptedFormatProvider

	// Held shared by each Encrypt, so an export or a close waits for those under way.
	mu    sync.RWMutex
	ended bool // exported or closed
}

var _ hkdfguard.PipelineValueEncryptor = (*Agent)(nil)

// Start has the tool check the hosts file and every key it pins, generate a DEK in a new agent
// process, and leave it running. Close the Agent, or export it, when done.
//
// It fails with ErrInvalidArgument for options the tool isn't run with, hkdfguard.ErrUnsupported on
// anything but Linux, an error matching fs.ErrNotExist when the tool isn't there, and a *ToolError
// when the tool refuses. When ctx ends while the tool is starting, the agent it starts is ended before
// this returns ctx's error.
func Start(ctx context.Context, options Options) (*Agent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("pipelineagent: hkdfguard-pipeline runs on Linux only: %w; use cryptoprovider/managed", hkdfguard.ErrUnsupported)
	}
	agent, arguments, err := prepare(options)
	if err != nil {
		return nil, err
	}
	return agent.start(ctx, arguments)
}

// prepare checks options, and returns the agent they describe and start's arguments.
func prepare(options Options) (*Agent, []string, error) {
	if err := hkdfguard.ValidateServiceName(options.ServiceName); err != nil {
		return nil, nil, err
	}
	if err := hkdfguard.CheckAeadAlgorithm(options.Algorithm); err != nil {
		return nil, nil, err
	}
	if options.KeyVersion < 0 || options.KeyVersion > math.MaxInt32 {
		return nil, nil, invalidArgument("the key version must be between 0 and %d, got %d", math.MaxInt32, options.KeyVersion)
	}
	lifetime := options.Lifetime
	if lifetime == 0 {
		lifetime = DefaultLifetime
	}
	seconds, err := wholeSeconds("the agent's lifetime", lifetime)
	if err != nil {
		return nil, nil, err
	}
	tool := options.ToolPath
	if tool == "" {
		tool = DefaultToolPath
	}
	if !filepath.IsAbs(tool) {
		return nil, nil, invalidArgument("the tool's path '%s' is not a full path", tool)
	}
	folder := options.AgentFolder
	if folder == "" {
		if folder = os.Getenv("XDG_RUNTIME_DIR"); folder == "" {
			return nil, nil, invalidArgument("there is no $XDG_RUNTIME_DIR here: set AgentFolder to a folder only this user can change, not beneath /tmp")
		}
	}
	if folder, err = filepath.Abs(folder); err != nil {
		return nil, nil, err
	}
	if options.HostsFile == "" {
		return nil, nil, invalidArgument("a hosts file is required")
	}
	hosts, err := filepath.Abs(options.HostsFile)
	if err != nil {
		return nil, nil, err
	}
	// Sealed, never plain: the agent then refuses to export the DEK in plaintext to anyone.
	arguments := []string{"--service-name", options.ServiceName, "--export", "sealed", "--hosts", hosts, "--ttl", seconds, "--agent-dir", folder}
	format := options.FormatProvider
	if format == nil {
		format = dek.NewDefaultFormatProvider()
	}
	return &Agent{tool: tool, keyVersion: options.KeyVersion, algorithm: options.Algorithm, formatProvider: format}, arguments, nil
}

// start runs the tool's start. Killed part-way it could leave behind an agent nobody knows the socket
// of, so ctx ending doesn't stop it: the agent is ended once its socket is known.
func (a *Agent) start(ctx context.Context, arguments []string) (*Agent, error) {
	startCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()
	output, err := run(startCtx, a.tool, "start", nil, arguments...)
	if err != nil {
		return nil, err
	}
	socket, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), agentVariable+"=")
	if !ok || !filepath.IsAbs(socket) || strings.ContainsRune(socket, '\n') {
		return nil, errors.New("pipelineagent: hkdfguard-pipeline start didn't print its agent's socket, so an agent may be left running until its lifetime ends")
	}
	a.socket = socket
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, a.Close())
	}
	return a, nil
}

// KeyVersion is the version stamped on every value.
func (a *Agent) KeyVersion() int { return a.keyVersion }

// Algorithm is the one algorithm the DEK is used with - the one each host must configure for its key
// file.
func (a *Agent) Algorithm() hkdfguard.AeadAlgorithm { return a.algorithm }

// Encrypt has the agent encrypt plaintext, bound to secretIdentifier (the configuration key or file
// name the value will be stored under), and returns the formatted value. plaintext is not zeroed: the
// caller owns it. secretIdentifier is an argument of the tool's: see the package documentation.
//
// It fails with hkdfguard.ErrInvalidConfigurationKey for an identifier that is empty, not UTF-8 or
// holds a NUL; ErrInvalidArgument for a plaintext over MaxPlaintextLength; hkdfguard.ErrClosed once
// the agent is exported or closed; the format provider's error for a value its hosts couldn't read;
// and a *ToolError when the tool refuses, as it does once the agent's lifetime has run out.
func (a *Agent) Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionProtectorEncrypt)
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionProtectorEncrypt,
		diagnostics.AttrName.String(secretIdentifier), diagnostics.AttrPlaintextLength.Int(len(plaintext)))

	formatted, err := a.encrypt(ctx, plaintext, secretIdentifier)
	if err != nil {
		diagnostics.RecordError(span, telemetry.LoggedError(err, secretIdentifier))
	}
	return formatted, err
}

func (a *Agent) encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error) {
	// The tool derives the same bytes itself; this is for its checks.
	if _, err := hkdfguard.ConfigurationAAD(secretIdentifier); err != nil {
		return "", err
	}
	if strings.IndexByte(secretIdentifier, 0) >= 0 {
		return "", fmt.Errorf("%w: the configuration key holds a NUL", hkdfguard.ErrInvalidConfigurationKey)
	}
	if len(plaintext) > MaxPlaintextLength {
		return "", invalidArgument("the value is %d bytes, over the tool's limit of %d", len(plaintext), MaxPlaintextLength)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.ended {
		return "", hkdfguard.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	output, err := run(ctx, a.tool, "encrypt", plaintext, "--agent", a.socket, "--secret-name", secretIdentifier,
		"--purpose", "configuration", "--algorithm", toolAlgorithm(a.algorithm), "--key-version", strconv.Itoa(a.keyVersion), "--value-stdin")
	if err != nil {
		return "", err
	}
	formatted := strings.TrimSuffix(output, "\n")
	value, err := a.formatProvider.Parse(ctx, formatted)
	if err != nil {
		return "", fmt.Errorf("pipelineagent: no host could read the encrypted value: %w", err)
	}
	// nonce(12) ‖ ciphertext ‖ tag(16), in base64, whose padding tells apart lengths that take as many characters.
	length := base64.StdEncoding.DecodedLen(len(value.Value)) - bytes.Count(value.Value, []byte("="))
	if value.KeyVersion != a.keyVersion || length != 12+len(plaintext)+16 {
		return "", errors.New("pipelineagent: hkdfguard-pipeline encrypt printed something other than this value, encrypted")
	}
	return formatted, nil
}

// Close ends the agent, which wipes the DEK and exports nothing. After ExportSealed, or a second time,
// it does nothing. When it fails the agent may still be running, until its lifetime ends; Close can be
// called again.
func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	if _, err := run(ctx, a.tool, "stop", nil, "--agent", a.socket); err != nil {
		if !a.gone() {
			return err
		}
	}
	a.ended = true
	return nil
}

// gone reports whether nothing listens on the agent's socket: it ended by itself, or was killed.
func (a *Agent) gone() bool {
	connection, err := net.DialTimeout("unix", a.socket, time.Second)
	if err == nil {
		_ = connection.Close()
		return false
	}
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

// String describes the agent by its algorithm and key version. It holds no key.
func (a *Agent) String() string {
	if a == nil {
		return "pipelineagent.Agent(nil)"
	}
	return fmt.Sprintf("pipelineagent.Agent(%v, key version %d)", a.algorithm, a.keyVersion)
}

// Format writes String whatever the verb.
func (a *Agent) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, a.String()) }

// LogValue is String, for log/slog.
func (a *Agent) LogValue() slog.Value { return slog.StringValue(a.String()) }

// toolAlgorithm is the tool's name for a valid algorithm.
func toolAlgorithm(algorithm hkdfguard.AeadAlgorithm) string {
	if algorithm == hkdfguard.ChaCha20Poly1305 {
		return "chachapoly"
	}
	return "aesgcm256"
}

// wholeSeconds is d as the tool takes a duration.
func wholeSeconds(what string, d time.Duration) (string, error) {
	if d < MinLifetime || d > MaxLifetime || d%time.Second != 0 {
		return "", invalidArgument("%s must be whole seconds between %v and %v, got %v", what, MinLifetime, MaxLifetime, d)
	}
	return strconv.FormatInt(int64(d/time.Second), 10), nil
}

package pipelineagent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/dek"
)

// These run a fake tool, a shell script that records how it was called and answers from files beside
// it. The integration module runs the real one.

const fakeScript = `#!/bin/sh
here=$(dirname "$0")
command=$1
{ for a in "$@"; do printf '%s\n' "$a"; done; } > "$here/$command.args"
env > "$here/$command.env"
echo "$command" >> "$here/calls"
[ "$command" = encrypt ] && cat > "$here/encrypt.stdin"
[ -f "$here/$command.sh" ] && . "$here/$command.sh"
[ -f "$here/$command.out" ] && cat "$here/$command.out"
exit 0
`

type fakeTool struct {
	t      *testing.T
	folder string
}

func newFakeTool(t *testing.T) *fakeTool {
	t.Helper()
	f := &fakeTool{t: t, folder: t.TempDir()}
	f.write("tool", fakeScript)
	if err := os.Chmod(f.path("tool"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("start.out", "HKDFGUARD_PIPELINE_AGENT="+f.path("agent.sock")+"\n")
	return f
}

func (f *fakeTool) path(name string) string { return filepath.Join(f.folder, name) }

func (f *fakeTool) write(name, contents string) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), []byte(contents), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeTool) read(name string) string {
	f.t.Helper()
	contents, err := os.ReadFile(f.path(name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(contents)
}

func (f *fakeTool) lines(name string) []string {
	return strings.Split(strings.TrimSuffix(f.read(name), "\n"), "\n")
}

// answer has encrypt print a value of the form a plaintext of length bytes has.
func (f *fakeTool) answer(version, length int) string {
	value := fmt.Sprintf("enc::v%d::%s", version, base64.StdEncoding.EncodeToString(make([]byte, 12+length+16)))
	f.write("encrypt.out", value+"\n")
	return value
}

func (f *fakeTool) options() Options {
	return Options{ServiceName: "com.company.orders", HostsFile: "/deploy/hosts.toml", KeyVersion: 3,
		Algorithm: hkdfguard.AES256GCM, ToolPath: f.path("tool"), AgentFolder: "/run/agents"}
}

func (f *fakeTool) start() *Agent {
	f.t.Helper()
	agent, err := Start(f.t.Context(), f.options())
	if err != nil {
		f.t.Fatal(err)
	}
	return agent
}

func TestStart_RunsASealedAgent_WithNoCredentialInItsEnvironment(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "do-not-pass-on")
	t.Setenv("LD_PRELOAD_LIKE", "do-not-pass-on")
	f := newFakeTool(t)
	options := f.options()
	options.Lifetime = 5 * time.Minute

	agent, err := Start(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"start", "--service-name", "com.company.orders", "--export", "sealed", "--hosts", "/deploy/hosts.toml", "--ttl", "300", "--agent-dir", "/run/agents"}
	if got := f.lines("start.args"); !slices.Equal(got, want) {
		t.Errorf("arguments %q; want %q", got, want)
	}
	if strings.Contains(f.read("start.env"), "do-not-pass-on") {
		t.Error("the tool was given this process's environment")
	}
	if agent.KeyVersion() != 3 || agent.Algorithm() != hkdfguard.AES256GCM {
		t.Errorf("agent is %v", agent)
	}
}

func TestStart_RefusesOptions_BeforeRunningTheTool(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Options)
		want   error
	}{
		"no service":         {func(o *Options) { o.ServiceName = "" }, hkdfguard.ErrInvalidServiceName},
		"no hosts file":      {func(o *Options) { o.HostsFile = "" }, ErrInvalidArgument},
		"no algorithm":       {func(o *Options) { o.Algorithm = 0 }, hkdfguard.ErrInvalidAlgorithm},
		"negative version":   {func(o *Options) { o.KeyVersion = -1 }, ErrInvalidArgument},
		"version too great":  {func(o *Options) { o.KeyVersion = 1 << 31 }, ErrInvalidArgument},
		"relative tool":      {func(o *Options) { o.ToolPath = "hkdfguard-pipeline" }, ErrInvalidArgument},
		"lifetime too short": {func(o *Options) { o.Lifetime = time.Second }, ErrInvalidArgument},
		"lifetime too long":  {func(o *Options) { o.Lifetime = 25 * time.Hour }, ErrInvalidArgument},
		"part of a second":   {func(o *Options) { o.Lifetime = time.Minute + time.Millisecond }, ErrInvalidArgument},
		"no agent folder":    {func(o *Options) { o.AgentFolder = "" }, ErrInvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_RUNTIME_DIR", "")
			f := newFakeTool(t)
			options := f.options()
			c.change(&options)
			if _, err := Start(t.Context(), options); !errors.Is(err, c.want) {
				t.Errorf("Start: %v; want %v", err, c.want)
			}
			if _, err := os.Lstat(f.path("calls")); !errors.Is(err, fs.ErrNotExist) {
				t.Error("the tool was run")
			}
		})
	}
}

func TestStart_ReportsTheToolsRefusal_AndAMissingTool(t *testing.T) {
	f := newFakeTool(t)
	f.write("start.sh", `printf 'error: RLIMIT_MEMLOCK is \033[31mtoo low\nraise it\n' >&2; exit 1`)

	_, err := Start(t.Context(), f.options())

	var refusal *ToolError
	if !errors.As(err, &refusal) || refusal.Command != "start" || refusal.ExitCode != 1 || refusal.Message != `RLIMIT_MEMLOCK is \x1b[31mtoo low raise it` {
		t.Errorf("Start: %#v", err)
	}

	options := f.options()
	options.ToolPath = f.path("absent")
	if _, err := Start(t.Context(), options); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Start without the tool: %v; want fs.ErrNotExist", err)
	}
}

func TestStart_RefusesAnAnswerThatIsNotASocket(t *testing.T) {
	for _, answer := range []string{"", "HKDFGUARD_PIPELINE_AGENT=\n", "HKDFGUARD_PIPELINE_AGENT=relative\n", "OTHER=/a\n", "HKDFGUARD_PIPELINE_AGENT=/a\n/b\n"} {
		f := newFakeTool(t)
		f.write("start.out", answer)
		if _, err := Start(t.Context(), f.options()); err == nil {
			t.Errorf("Start took %q", answer)
		}
	}
}

func TestStart_EndsTheAgent_WhenTheContextEndsWhileItStarts(t *testing.T) {
	f := newFakeTool(t)
	f.write("start.sh", `touch "$here/starting"; sleep 0.5`)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		for {
			if _, err := os.Lstat(f.path("starting")); err == nil {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	if _, err := Start(ctx, f.options()); !errors.Is(err, context.Canceled) {
		t.Errorf("Start: %v; want context.Canceled", err)
	}
	if got := f.lines("calls"); !slices.Equal(got, []string{"start", "stop"}) {
		t.Errorf("ran %q; want the agent started, then stopped", got)
	}
}

func TestEncrypt_SendsTheValueOnStandardInputOnly(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	plaintext := []byte("s3cret\n")
	want := f.answer(3, len(plaintext))

	got, err := agent.Encrypt(t.Context(), plaintext, "prod__orders__key")

	if err != nil || got != want {
		t.Fatalf("Encrypt: %q, %v; want %q", got, err, want)
	}
	if sent := f.read("encrypt.stdin"); sent != "s3cret\n" {
		t.Errorf("sent %q", sent)
	}
	arguments := []string{"encrypt", "--agent", f.path("agent.sock"), "--secret-name", "prod__orders__key", "--purpose", "configuration", "--algorithm", "aesgcm256", "--key-version", "3", "--value-stdin"}
	if ran := f.lines("encrypt.args"); !slices.Equal(ran, arguments) {
		t.Errorf("arguments %q; want %q", ran, arguments)
	}
	if string(plaintext) != "s3cret\n" {
		t.Error("the caller's plaintext was changed")
	}
}

func TestEncrypt_AnEmptyValue_StillGivesTheToolAnEmptyStandardInput(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	f.answer(3, 0)
	for _, plaintext := range [][]byte{nil, {}} {
		if _, err := agent.Encrypt(t.Context(), plaintext, "name"); err != nil {
			t.Error(err)
		}
	}
}

func TestEncrypt_NamesChaCha20Poly1305AsTheToolDoes(t *testing.T) {
	f := newFakeTool(t)
	options := f.options()
	options.Algorithm = hkdfguard.ChaCha20Poly1305
	agent, err := Start(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	f.answer(3, 1)
	if _, err := agent.Encrypt(t.Context(), []byte("x"), "name"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.lines("encrypt.args"), "chachapoly") {
		t.Errorf("arguments %q", f.lines("encrypt.args"))
	}
}

func TestEncrypt_RefusesAnythingButTheValueEncrypted(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	for name, answer := range map[string]func(){
		"nothing":         func() { f.write("encrypt.out", "") },
		"no version":      func() { f.write("encrypt.out", base64.StdEncoding.EncodeToString(make([]byte, 29))+"\n") },
		"another version": func() { f.answer(4, 1) },
		"another length":  func() { f.answer(3, 2) },
		"two lines":       func() { f.write("encrypt.out", f.answer(3, 1)+"\nmore\n") },
	} {
		answer()
		if got, err := agent.Encrypt(t.Context(), []byte("x"), "name"); err == nil || got != "" {
			t.Errorf("%s: Encrypt gave %q, %v", name, got, err)
		}
	}
}

func TestEncrypt_RefusesAValueOverTheHostsFormatLimit(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	plaintext := make([]byte, 4000)
	f.answer(3, len(plaintext))

	if _, err := agent.Encrypt(t.Context(), plaintext, "name"); !errors.Is(err, dek.ErrInvalidFormat) {
		t.Errorf("Encrypt: %v; want dek.ErrInvalidFormat", err)
	}

	larger, err := dek.NewDefaultFormatProviderWithLimit(8192)
	if err != nil {
		t.Fatal(err)
	}
	options := f.options()
	options.FormatProvider = larger
	if agent, err = Start(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Encrypt(t.Context(), plaintext, "name"); err != nil {
		t.Errorf("under a larger limit: %v", err)
	}
}

func TestEncrypt_RefusesBadArguments_WithoutRunningTheTool(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	for _, name := range []string{"", "\xff", "a\x00b"} {
		if _, err := agent.Encrypt(t.Context(), []byte("x"), name); !errors.Is(err, hkdfguard.ErrInvalidConfigurationKey) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if _, err := agent.Encrypt(t.Context(), make([]byte, MaxPlaintextLength+1), "name"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a value too large: %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := agent.Encrypt(ended, []byte("x"), "name"); !errors.Is(err, context.Canceled) {
		t.Errorf("an ended context: %v", err)
	}
	if got := f.lines("calls"); !slices.Equal(got, []string{"start"}) {
		t.Errorf("ran %q", got)
	}
}

func TestEncrypt_AToolThatCannotRun_IsReportedWithoutTheSecretsName(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	if err := os.Remove(f.path("tool")); err != nil {
		t.Fatal(err)
	}
	_, err := agent.Encrypt(t.Context(), []byte("s3cret"), "private-name")
	if err == nil || strings.Contains(err.Error(), "private-name") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("Encrypt: %v", err)
	}
}

func TestEncrypt_IsStopped_WhenTheContextEnds(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	f.write("encrypt.sh", "exec sleep 30")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := agent.Encrypt(ctx, []byte("x"), "name"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Encrypt: %v; want context.DeadlineExceeded", err)
	}
}

func TestClose_StopsTheAgentOnce_AndEndsEncrypting(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	for range 2 {
		if err := agent.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.lines("calls"); !slices.Equal(got, []string{"start", "stop"}) {
		t.Errorf("ran %q; want one stop", got)
	}
	if _, err := agent.Encrypt(t.Context(), []byte("x"), "name"); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("Encrypt after Close: %v", err)
	}
	if _, err := agent.ExportSealed(t.Context(), "out", SealOptions{ExpiresIn: time.Hour, SigningKeyFile: "k"}); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("ExportSealed after Close: %v", err)
	}
}

func TestClose_AnAgentThatIsGone(t *testing.T) {
	f := newFakeTool(t)
	f.write("stop.sh", "echo 'error: no' >&2; exit 1")

	agent := f.start()
	listener, err := net.Listen("unix", f.path("agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var refusal *ToolError
	if err := agent.Close(); !errors.As(err, &refusal) {
		t.Errorf("Close with the agent still there: %v; want a *ToolError", err)
	}
	// Killed, an agent leaves its socket behind with nothing listening.
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = listener.Close()
	if err := agent.Close(); err != nil {
		t.Errorf("Close after the agent was killed: %v", err)
	}

	// Its lifetime over, it has removed its socket.
	if err := os.Remove(f.path("agent.sock")); err != nil {
		t.Fatal(err)
	}
	if err := f.start().Close(); err != nil {
		t.Errorf("Close after the agent's lifetime: %v", err)
	}
}

const fakeManifest = `{"format":"hkdfguard-pipeline-manifest-v1","mode":"sealed","signer_fingerprint":"ab","signed":%t,"values":[],
"hosts":[{"name":"%s","delivery_key_id":"cd","envelope_id":"ef","created_at":100,"expires_at":1000}],"added_later":1}`

// exports has export write a release for one host, orders-01, with a manifest of its own.
func (f *fakeTool) exports(manifest string) {
	f.write("manifest", manifest)
	f.write("export.sh", `out=$5; mkdir -p "$out/hosts/orders-01"; cp "$here/manifest" "$out/manifest.json"
for n in envelope message mu; do echo x > "$out/hosts/orders-01/dek.$n"; done`)
}

func TestExportSealed_ReturnsEachHostsFiles_AndEndsTheAgent(t *testing.T) {
	for _, signed := range []bool{true, false} {
		f := newFakeTool(t)
		agent := f.start()
		f.exports(fmt.Sprintf(fakeManifest, signed, "orders-01"))
		out := f.path("out")
		options := SealOptions{ExpiresIn: 15 * time.Minute, SigningKeyFile: "/k/signer.key"}
		flags := []string{"--sign-key", "/k/signer.key"}
		if !signed {
			options = SealOptions{ExpiresIn: 15 * time.Minute, SignerPublicKeyFile: "/k/signer.pub"}
			flags = []string{"--unsigned", "--signer-public-key", "/k/signer.pub"}
		}

		release, err := agent.ExportSealed(t.Context(), out, options)
		if err != nil {
			t.Fatal(err)
		}

		want := append([]string{"export", "--agent", f.path("agent.sock"), "--out", out, "--expires-in", "900"}, flags...)
		if got := f.lines("export.args"); !slices.Equal(got, want) {
			t.Errorf("arguments %q; want %q", got, want)
		}
		host := SealedHost{Name: "orders-01", EnvelopeFile: out + "/hosts/orders-01/dek.envelope", DeliveryKeyID: "cd", EnvelopeID: "ef",
			CreatedAt: time.Unix(100, 0).UTC(), ExpiresAt: time.Unix(1000, 0).UTC()}
		if !signed {
			host.MessageFile, host.MuFile = out+"/hosts/orders-01/dek.message", out+"/hosts/orders-01/dek.mu"
		}
		if release.Signed != signed || release.SignerFingerprint != "ab" || release.ManifestFile != out+"/manifest.json" || !slices.Equal(release.Hosts, []SealedHost{host}) {
			t.Errorf("release %+v; want host %+v", release, host)
		}
		if _, err := agent.Encrypt(t.Context(), []byte("x"), "name"); !errors.Is(err, hkdfguard.ErrClosed) {
			t.Errorf("Encrypt after the export: %v", err)
		}
		if err := agent.Close(); err != nil || slices.Contains(f.lines("calls"), "stop") {
			t.Errorf("Close after the export: %v, ran %q", err, f.lines("calls"))
		}
	}
}

func TestExportSealed_RefusedByTheTool_CanBeMadeAgain(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	options := SealOptions{ExpiresIn: time.Hour, SigningKeyFile: "/k"}
	f.write("export.sh", "echo 'error: no key' >&2; exit 1")
	var refusal *ToolError
	if _, err := agent.ExportSealed(t.Context(), f.path("out"), options); !errors.As(err, &refusal) {
		t.Fatalf("ExportSealed: %v; want a *ToolError", err)
	}
	f.exports(fmt.Sprintf(fakeManifest, true, "orders-01"))
	if _, err := agent.ExportSealed(t.Context(), f.path("out"), options); err != nil {
		t.Errorf("made again: %v", err)
	}
}

func TestExportSealed_RefusesOptions_WithoutRunningTheTool(t *testing.T) {
	f := newFakeTool(t)
	agent := f.start()
	for name, c := range map[string]struct {
		folder  string
		options SealOptions
	}{
		"no expiry":   {"out", SealOptions{SigningKeyFile: "k"}},
		"no signer":   {"out", SealOptions{ExpiresIn: time.Hour}},
		"two signers": {"out", SealOptions{ExpiresIn: time.Hour, SigningKeyFile: "k", SignerPublicKeyFile: "p"}},
		"no folder":   {"", SealOptions{ExpiresIn: time.Hour, SigningKeyFile: "k"}},
	} {
		if _, err := agent.ExportSealed(t.Context(), c.folder, c.options); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if slices.Contains(f.lines("calls"), "export") {
		t.Error("the tool was run")
	}
}

func TestExportSealed_RefusesAReleaseItCannotTrust(t *testing.T) {
	for name, manifest := range map[string]string{
		"not JSON":         "{",
		"another format":   strings.Replace(fmt.Sprintf(fakeManifest, true, "orders-01"), "manifest-v1", "manifest-v2", 1),
		"plain":            strings.Replace(fmt.Sprintf(fakeManifest, true, "orders-01"), `"sealed"`, `"plain"`, 1),
		"unsigned":         fmt.Sprintf(fakeManifest, false, "orders-01"),
		"a path as a host": fmt.Sprintf(fakeManifest, true, "../orders-01"),
		"a dot as a host":  fmt.Sprintf(fakeManifest, true, "."),
		"a missing host":   fmt.Sprintf(fakeManifest, true, "orders-02"),
	} {
		f := newFakeTool(t)
		agent := f.start()
		f.exports(manifest)
		if release, err := agent.ExportSealed(t.Context(), f.path("out"), SealOptions{ExpiresIn: time.Hour, SigningKeyFile: "/k"}); err == nil {
			t.Errorf("%s: took %+v", name, release)
		}
	}
}

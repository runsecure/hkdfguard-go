package integration

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent"
	"github.com/runsecure/hkdfguard-go/pipeline"
)

// End to end over the real hkdfguard-pipeline: a pipeline whose DEK never enters Go encrypts a secret
// store's values and seals the DEK, and a host wraps it from the envelope and decrypts them.
//
// The host here is hkdfguard built with --cfg hkdfguard_test_paths, so that it reads the policy this
// test writes and needs no root, TPM or installed policy, as hkdfguard-native-linux's
// scripts/pipeline-e2e.sh builds it:
//
//	RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths cargo build -p hkdfguard --bin hkdfguard
//	cargo build -p hkdfguard-pipeline

const agentService = "com.example.orders"

// memoryStore is a secret store held in memory.
type memoryStore map[string]string

func (memoryStore) IsValidName(string) bool { return true }

func (m memoryStore) ReadSecret(ctx context.Context, name string, secret *pipeline.Secret) error {
	return secret.ProtectSecret(ctx, []byte(m[name]))
}

// agentHost is a host and its pipeline, on this machine.
type agentHost struct {
	t              *testing.T
	tool, hostTool string
	folder         string
	fingerprint    string // the pipeline's signer's
}

func newAgentHost(t *testing.T) *agentHost {
	t.Helper()
	h := &agentHost{t: t, tool: os.Getenv("HKDFGUARD_TEST_PIPELINE_TOOL"), hostTool: os.Getenv("HKDFGUARD_TEST_PIPELINE_HOST_TOOL")}
	if h.tool == "" || h.hostTool == "" {
		t.Skip("set HKDFGUARD_TEST_PIPELINE_TOOL and HKDFGUARD_TEST_PIPELINE_HOST_TOOL to hkdfguard-pipeline and a test build of hkdfguard")
	}
	// Not t.TempDir: neither the agent nor the host uses a folder beneath /tmp.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if h.folder, err = os.MkdirTemp(cache, "hkg-"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(h.folder) })
	for _, name := range []string{"secrets", "delivery", "delivery/state", "keys", "run"} {
		if err := os.Mkdir(h.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	h.write("secrets/"+agentService, string(kek))

	h.host("signer-key", "create", "--private-key-out", h.path("signer.key"), "--public-key-out", h.path("signer.pub"))
	h.fingerprint = strings.TrimSpace(h.host("delivery-signer", "fingerprint", "--public-key", h.path("signer.pub")))
	h.write("policy.toml", fmt.Sprintf(`security_model = "developer"
[selection]
mode = "require"
provider = "external-secret"
[external_secret]
dir = %q
[startup_behavior]
setup_min_delay_ms = 0
[key_files]
roots = [%q]
[delivery]
key_dir = %q
[delivery.pinned_signers]
%q = [%q]
`, h.path("secrets"), h.folder, h.path("delivery"), agentService, h.fingerprint))
	key := strings.TrimSpace(h.host("delivery-key", "create", "--service-name", agentService, "--public-key-out", h.path("host-01.ek")))
	h.write("hosts.toml", fmt.Sprintf("[[hosts]]\nname = \"host-01\"\nencapsulation_key = \"host-01.ek\"\nfingerprint = %q\n", key))
	return h
}

func (h *agentHost) path(name string) string { return filepath.Join(h.folder, name) }

func (h *agentHost) write(name, contents string) {
	h.t.Helper()
	if err := os.WriteFile(h.path(name), []byte(contents), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *agentHost) tryHost(arguments ...string) (string, error) {
	command := exec.Command(h.hostTool, arguments...)
	command.Env = append(os.Environ(), "HKDFGUARD_POLICY_FILE="+h.path("policy.toml"))
	var stderr strings.Builder
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("hkdfguard %s: %w: %s", arguments[0], err, stderr.String())
	}
	return string(output), nil
}

func (h *agentHost) host(arguments ...string) string {
	h.t.Helper()
	output, err := h.tryHost(arguments...)
	if err != nil {
		h.t.Fatal(err)
	}
	return output
}

func (h *agentHost) start(algorithm hkdfguard.AeadAlgorithm) *pipelineagent.Agent {
	h.t.Helper()
	agent, err := pipelineagent.Start(h.t.Context(), pipelineagent.Options{ServiceName: agentService, HostsFile: h.path("hosts.toml"),
		KeyVersion: keyFileVersion, Algorithm: algorithm, ToolPath: h.tool, AgentFolder: h.path("run"), Lifetime: 2 * time.Minute})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		if err := agent.Close(); err != nil {
			h.t.Errorf("Close: %v", err)
		}
	})
	return agent
}

func (h *agentHost) requireNoAgent() {
	h.t.Helper()
	// The agent answers just before it removes its folder.
	for range 100 {
		if entries, err := os.ReadDir(h.path("run")); err == nil && len(entries) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Error("the agent's folder was left behind")
}

func TestAPipelineAgent_SecretsAreReadOnTheHostItSealedTheDEKTo(t *testing.T) {
	for _, algorithm := range algorithms {
		t.Run(algorithm.String(), func(t *testing.T) {
			h := newAgentHost(t)
			store := memoryStore{"prod/api-key": "k-0123456789", "prod/greeting": "pässwörd with a newline\n"}
			agent := h.start(algorithm)

			writer, err := pipeline.New(agent, []string{"prod/api-key", "prod/greeting"}, store, pipeline.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if err := writer.PullSecrets(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := writer.WriteProtectedSecretFiles(h.path("out")); err != nil {
				t.Fatal(err)
			}
			release, err := agent.ExportSealed(t.Context(), h.path("release"), pipelineagent.SealOptions{ExpiresIn: 10 * time.Minute, SigningKeyFile: h.path("signer.key")})
			if err != nil {
				t.Fatal(err)
			}
			h.requireNoAgent()

			if !release.Signed || release.SignerFingerprint != h.fingerprint || len(release.Hosts) != 1 || release.Hosts[0].Name != "host-01" {
				t.Fatalf("release %+v", release)
			}
			if lifetime := release.Hosts[0].ExpiresAt.Sub(release.Hosts[0].CreatedAt); lifetime != 10*time.Minute {
				t.Errorf("the envelope lives %v", lifetime)
			}
			keyFile := h.path("keys/orders.key")
			h.host("wrap", "-sn", agentService, "-kf", keyFile, "--dek-envelope-file", release.Hosts[0].EnvelopeFile)
			for secret, want := range store {
				fileName := pipeline.FileName(secret)
				contents, err := os.ReadFile(filepath.Join(h.path("out"), fileName))
				if err != nil {
					t.Fatal(err)
				}
				value, ok := strings.CutPrefix(string(contents), fmt.Sprintf("enc::v%d::", keyFileVersion))
				if !ok {
					t.Fatalf("%s holds %q", fileName, contents)
				}
				decrypt := func(name string) (string, error) {
					return h.tryHost("decrypt", "-sn", agentService, "-kf", keyFile, "--secret-name", name, "--algorithm", toolAlgorithm(algorithm), "--value", value, "--raw")
				}
				if got, err := decrypt(fileName); err != nil || got != want {
					t.Errorf("%s decrypts as %q, %v; want %q", fileName, got, err, want)
				}
				if _, err := decrypt("another"); err == nil {
					t.Errorf("%s decrypts under another name", fileName)
				}
			}
		})
	}
}

func toolAlgorithm(a hkdfguard.AeadAlgorithm) string {
	if a == hkdfguard.ChaCha20Poly1305 {
		return "chachapoly"
	}
	return "aesgcm256"
}

func TestAPipelineAgent_WithAnOutsideSigner_LeavesUnsignedEnvelopes(t *testing.T) {
	h := newAgentHost(t)
	agent := h.start(hkdfguard.AES256GCM)
	release, err := agent.ExportSealed(t.Context(), h.path("release"), pipelineagent.SealOptions{ExpiresIn: time.Minute, SignerPublicKeyFile: h.path("signer.pub")})
	if err != nil {
		t.Fatal(err)
	}
	if release.Signed || release.SignerFingerprint != h.fingerprint {
		t.Errorf("release %+v", release)
	}
	if mu, err := os.ReadFile(release.Hosts[0].MuFile); err != nil || len(mu) != 64 {
		t.Errorf("mu is %d bytes, %v; want 64", len(mu), err)
	}
	if _, err := h.tryHost("wrap", "-sn", agentService, "-kf", h.path("keys/orders.key"), "--dek-envelope-file", release.Hosts[0].EnvelopeFile); err == nil {
		t.Error("the host took an unsigned envelope")
	}
}

func TestAPipelineAgent_Closed_ExportsNothing(t *testing.T) {
	h := newAgentHost(t)
	agent := h.start(hkdfguard.AES256GCM)
	if _, err := agent.Encrypt(t.Context(), nil, "empty"); err != nil {
		t.Errorf("an empty value: %v", err)
	}
	// A signing key that isn't there leaves the agent running, to be asked again.
	if _, err := agent.ExportSealed(t.Context(), h.path("release"), pipelineagent.SealOptions{ExpiresIn: time.Minute, SigningKeyFile: h.path("absent")}); err == nil {
		t.Error("exported without a signing key")
	}
	if _, err := agent.Encrypt(t.Context(), []byte("x"), "name"); err != nil {
		t.Errorf("after a refused export: %v", err)
	}
	if err := agent.Close(); err != nil {
		t.Fatal(err)
	}
	h.requireNoAgent()
}

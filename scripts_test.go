package hkdfguard_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The release scripts decide what gets published, so their refusals are tested here, each on a throwaway
// repository whose origin is a folder. Nothing reaches GitHub: gh and curl are stubs.

func requireScriptTools(t *testing.T, tools ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is needed: %v", tool, err)
		}
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func copyScript(t *testing.T, root, name string) string {
	t.Helper()
	script, err := os.ReadFile(filepath.Join("scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "scripts", name), string(script), 0o755)
	return string(script)
}

// releaseRepository is a clone, on main, of a repository ready to be tagged by tag-release.sh.
type releaseRepository struct {
	t       *testing.T
	root    string
	stubs   string // the folder gh and curl come from
	version string // the script's VERSION
}

func newReleaseRepository(t *testing.T) *releaseRepository {
	t.Helper()
	requireScriptTools(t, "bash", "git")
	folder := t.TempDir()
	r := &releaseRepository{t: t, root: filepath.Join(folder, "clone"), stubs: filepath.Join(folder, "stubs")}
	// The script takes the repository's owner and name from the end of origin's address.
	origin := filepath.Join(folder, "github.com", "runsecure", "hkdfguard-go.git")
	r.command(folder, "git", "init", "-q", "--bare", "-b", "main", origin)
	r.command(folder, "git", "clone", "-q", origin, r.root)
	r.git("switch", "-q", "-C", "main")

	script := copyScript(t, r.root, "tag-release.sh")
	copyScript(t, r.root, "release-tag.sh")
	version := regexp.MustCompile(`(?m)^VERSION="([^"]+)"$`).FindStringSubmatch(script)
	if version == nil {
		t.Fatal("tag-release.sh no longer sets VERSION")
	}
	r.version = version[1]
	writeFile(t, filepath.Join(r.root, "go.mod"), "module github.com/runsecure/hkdfguard-go\n", 0o644)
	writeFile(t, filepath.Join(r.root, ".github", "release-signers"), "nobody@example.com ssh-ed25519 AAAA\n", 0o644)
	r.git("add", "-A")
	r.git("commit", "-q", "-m", "main")
	r.git("push", "-q", "origin", "main", "main:develop")
	r.stub("gh", `[ "$1" = auth ] || echo '{"total_count":1}'`)
	r.stub("curl", "exit 9")
	return r
}

// stub puts a program called name first on the scripts' PATH.
func (r *releaseRepository) stub(name, body string) string {
	r.t.Helper()
	path := filepath.Join(r.stubs, name)
	writeFile(r.t, path, "#!/bin/sh\n"+body+"\n", 0o755)
	return path
}

func (r *releaseRepository) environment(extra ...string) []string {
	environment := []string{"PATH=" + r.stubs + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + r.stubs, "TMPDIR=" + r.t.TempDir(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}
	return append(environment, extra...)
}

func (r *releaseRepository) command(folder, name string, arguments ...string) string {
	r.t.Helper()
	command := exec.Command(name, arguments...)
	command.Dir, command.Env = folder, r.environment()
	output, err := command.CombinedOutput()
	if err != nil {
		r.t.Fatalf("%s %q: %v\n%s", name, arguments, err, output)
	}
	return strings.TrimSpace(string(output))
}

func (r *releaseRepository) git(arguments ...string) string {
	r.t.Helper()
	return r.command(r.root, "git", arguments...)
}

// refused runs tag-release.sh, which must exit 1, and returns its output.
func (r *releaseRepository) refused(extra ...string) string {
	r.t.Helper()
	command := exec.Command("bash", "scripts/tag-release.sh")
	command.Dir, command.Env = r.root, r.environment(extra...)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		r.t.Fatalf("tag-release.sh: %v; want exit status 1\n%s", err, output)
	}
	return string(output)
}

// git takes a short origin/main for a tag of that name before the branch, so a pushed tag could choose the
// commit released and the signers it is checked against.
func TestTagRelease_IgnoresATagNamedOriginMain(t *testing.T) {
	r := newReleaseRepository(t)
	main := r.git("rev-parse", "HEAD")
	r.git("switch", "-q", "-c", "elsewhere")
	writeFile(t, filepath.Join(r.root, ".github", "release-signers"), "attacker@example.com ssh-ed25519 AAAA\n", 0o644)
	r.git("commit", "-q", "-a", "-m", "not on main")
	r.git("tag", "origin/main")
	r.git("switch", "-q", "main")

	// Everything up to signing passes, on the real main.
	output := r.refused()

	if !strings.Contains(output, "git has no signing key") {
		t.Errorf("stopped elsewhere:\n%s", output)
	}
	if at := r.git("rev-parse", "HEAD"); at != main {
		t.Errorf("main moved from %s to %s", main, at)
	}
}

// A tag whose OpenPGP signature this machine's own keyring accepts isn't signed by a listed key.
func TestTagRelease_RefusesATagSignedWithAnUnlistedOpenPGPKey(t *testing.T) {
	r := newReleaseRepository(t)
	r.git("config", "gpg.program", r.stub("gpg", `cat >/dev/null
echo "[GNUPG:] NEWSIG"
echo "[GNUPG:] GOODSIG 0123456789ABCDEF someone"
echo "[GNUPG:] VALIDSIG 0123456789ABCDEF0123456789ABCDEF01234567 2026-01-01 1767225600 0 4 0 22 8 00 0123456789ABCDEF0123456789ABCDEF01234567"
echo "[GNUPG:] TRUST_ULTIMATE 0 pgp"`))
	object := filepath.Join(t.TempDir(), "tag")
	writeFile(t, object, "object "+r.git("rev-parse", "HEAD")+"\ntype commit\ntag "+r.version+"\ntagger t <t@example.com> 1767225600 +0000\n\n"+
		r.version+"\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n", 0o644)
	r.git("update-ref", "refs/tags/"+r.version, r.git("hash-object", "-t", "tag", "-w", object))
	r.git("verify-tag", r.version) // git itself accepts it

	if output := r.refused(); !strings.Contains(output, "tag "+r.version+" is not signed by a key") {
		t.Errorf("not refused for its signature:\n%s", output)
	}
}

// Every account on the machine can read a running command's arguments.
func TestTagRelease_NeverPutsTheTokenOnACommandLine(t *testing.T) {
	r := newReleaseRepository(t)
	seen := t.TempDir()
	r.stub("gh", "exit 1") // not signed in, so curl is used
	r.stub("curl", `printf '%s\n' "$@" > '`+seen+`/arguments'
cat > '`+seen+`/input'
echo '{"total_count":1}'`)

	output := r.refused("GITHUB_TOKEN=tok-123")

	if !strings.Contains(output, "CI has passed") {
		t.Errorf("curl's answer wasn't used:\n%s", output)
	}
	arguments, err := os.ReadFile(filepath.Join(seen, "arguments"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile(filepath.Join(seen, "input"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(arguments), "tok-123") {
		t.Errorf("curl was run with the token in its arguments:\n%s", arguments)
	}
	if strings.TrimSpace(string(input)) != "Authorization: Bearer tok-123" {
		t.Errorf("curl read %q", input)
	}
}

// A replaced path is compared whole, so one that only starts like the module's folder is refused.
func TestReleaseTag_ReadsAReplacedPathWithASpaceWhole(t *testing.T) {
	requireScriptTools(t, "bash", "go", "awk")
	for _, test := range []struct{ folder, want string }{
		{"./securefile", "module_dir=.\n"},
		{"./securefile evil", "not that module's directory"},
	} {
		root := t.TempDir()
		copyScript(t, root, "release-tag.sh")
		writeFile(t, filepath.Join(root, "go.mod"), "module github.com/runsecure/hkdfguard-go\n\nreplace github.com/runsecure/hkdfguard-go/securefile => \""+test.folder+"\"\n", 0o644)
		for _, folder := range []string{"securefile", "securefile evil"} {
			writeFile(t, filepath.Join(root, folder, "go.mod"), "module github.com/runsecure/hkdfguard-go/securefile\n", 0o644)
		}
		command := exec.Command("bash", "scripts/release-tag.sh", "v1.2.3")
		command.Dir, command.Env = root, append(os.Environ(), "GOWORK=off", "GOFLAGS=")
		output, err := command.CombinedOutput()
		if (err == nil) != (test.folder == "./securefile") || !strings.Contains(string(output), test.want) {
			t.Errorf("%q: %v\n%s", test.folder, err, output)
		}
	}
}

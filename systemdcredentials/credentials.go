package systemdcredentials

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/runsecure/hkdfguard-go/securefile"
)

// CredentialsDirectoryVariable is the environment variable systemd names a service's credentials
// directory in.
const CredentialsDirectoryVariable = "CREDENTIALS_DIRECTORY"

// MaxNameLength is the longest credential name.
const MaxNameLength = 255

// MaxEncryptedLength is the largest encrypted credential file Decrypt reads: room for MaxLength
// bytes once encrypted and base64-encoded, with their header.
const MaxEncryptedLength = 2 * MaxLength

// Credentials encrypts and decrypts Linux credentials with systemd-creds, which binds each to this
// machine's host key, its TPM, or both (Options.Key), and to its name: a credential renamed fails
// to decrypt. Safe for concurrent use.
type Credentials struct {
	executablePath string
	key            string
	userScope      bool
	timeout        time.Duration
	runner         runner
	// readEncrypted reads an encrypted credential file, refusing one from a location that isn't
	// trusted; the tests read theirs from wherever they are.
	readEncrypted func(ctx context.Context, path string) ([]byte, error)
}

// New returns Credentials that run systemd-creds as options say. It fails with
// ErrUnsupportedPlatform anywhere but Linux, and with ErrInvalidArgument for an executable path
// that isn't absolute, a Key that isn't one, or a negative timeout.
func New(options Options) (*Credentials, error) {
	if err := requireLinux(runtime.GOOS == "linux"); err != nil {
		return nil, err
	}
	return newWithRunner(options, processRunner{})
}

func requireLinux(isLinux bool) error {
	if !isLinux {
		return ErrUnsupportedPlatform
	}
	return nil
}

// newWithRunner runs systemd-creds through runner, on any OS, for tests.
func newWithRunner(options Options, runner runner) (*Credentials, error) {
	path := options.ExecutablePath
	if path == "" {
		path = DefaultExecutablePath
	}
	if path[0] != '/' {
		return nil, fmt.Errorf("%w: the systemd-creds path must be absolute, not '%s'", ErrInvalidArgument, options.ExecutablePath)
	}
	key, ok := options.Key.argument()
	if !ok {
		return nil, fmt.Errorf("%w: the key must be KeyAuto, KeyHost, KeyTPM2 or KeyHostAndTPM2, not %d", ErrInvalidArgument, options.Key)
	}
	timeout := options.Timeout
	switch {
	case timeout == 0:
		timeout = DefaultTimeout
	case timeout < 0:
		return nil, fmt.Errorf("%w: the timeout must be positive, not %v", ErrInvalidArgument, options.Timeout)
	}
	trust := options.Trust
	return &Credentials{executablePath: path, key: key, userScope: options.UserScope, timeout: timeout, runner: runner,
		readEncrypted: func(ctx context.Context, path string) ([]byte, error) {
			return securefile.ReadTrustedFile(ctx, path, trust, MaxEncryptedLength)
		}}, nil
}

// IsValidName reports whether name can be a credential's name: 1-MaxNameLength ASCII letters,
// digits, '.', '_' and '-', not "." or "..", and not starting with '-', so it is always a file name
// and never an option.
func IsValidName(name string) bool {
	if name == "" || len(name) > MaxNameLength || name == "." || name == ".." || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Encrypt encrypts plaintext as the credential name, written to outputPath - systemd-creds encrypt
// --name=name - with the plaintext on its standard input, never a file or its command line.
// plaintext is the caller's, and isn't wiped. It fails with ErrInvalidName or ErrInvalidArgument
// before anything runs, with a *CommandError when systemd-creds fails, and with ErrTimeout when it
// doesn't finish in time; ctx cancels the run, killing it.
func (c *Credentials) Encrypt(ctx context.Context, name string, plaintext []byte, outputPath string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkPath(outputPath); err != nil {
		return err
	}
	arguments := []string{"--name=" + name, "--with-key=" + c.key}
	if c.userScope {
		arguments = append(arguments, "--user")
	}
	arguments = append(arguments, "encrypt", "-", outputPath)

	// Encrypting writes to outputPath, not stdout: there is nothing to keep.
	output, err := c.run(ctx, "encrypt", arguments, plaintext)
	if err != nil {
		return err
	}
	return output.Close()
}

// Decrypt decrypts the credential name from inputPath - systemd-creds decrypt --name=name -
// reading the value straight from its standard output into a Credential. A credential encrypted
// under another name fails, as does one encrypted on another machine. Close the Credential once
// used, which wipes it.
//
// The file is read here, not by systemd-creds, and only from where no one but root and
// Options.Trust could have written or replaced it (securefile.ReadTrustedFile, up to
// MaxEncryptedLength bytes); what was read is handed to systemd-creds on its standard input, so
// the file checked is the file decrypted. One that isn't there, or isn't trusted, fails with a
// *securefile.KeyFileError (fs.ErrNotExist; securefile.ErrUntrusted) before systemd-creds runs.
//
// Decrypting a system credential directly needs what encrypting it used: root, for the host key,
// and access to the TPM for a TPM-bound one. An unprivileged service reads it through
// LoadCredentialEncrypted= instead (ReadLoadedCredential), or uses Options.UserScope credentials.
func (c *Credentials) Decrypt(ctx context.Context, name, inputPath string) (*Credential, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if err := checkPath(inputPath); err != nil {
		return nil, err
	}
	arguments := []string{"--name=" + name, "--newline=no"}
	if c.userScope {
		arguments = append(arguments, "--user")
	}
	encrypted, err := c.readEncrypted(ctx, inputPath)
	if err != nil {
		return nil, err
	}
	arguments = append(arguments, "decrypt", "-", "-")
	return c.run(ctx, "decrypt", arguments, encrypted)
}

func (c *Credentials) run(ctx context.Context, verb string, arguments []string, stdin []byte) (*Credential, error) {
	result, err := c.runner.run(ctx, c.executablePath, arguments, stdin, c.timeout)
	if err != nil {
		return nil, err
	}
	if result.exitCode == 0 {
		return result.output, nil
	}
	_ = result.output.Close()
	return nil, &CommandError{Verb: verb, ExitCode: result.exitCode, Stderr: result.stderr}
}

// ReadLoadedCredential reads the credential name that systemd decrypted for this service -
// LoadCredentialEncrypted= or SetCredentialEncrypted= in its unit - from its in-memory credentials
// directory under /run, which only the service can read: credentialsDirectory, or, when that is
// empty, the one $CREDENTIALS_DIRECTORY names. It returns nil and no error when there is no such
// credential, or no credentials directory; ErrInvalidName for a name that can't be one;
// ErrInvalidArgument for a credentials directory that isn't an absolute path, or a credential
// that isn't a regular file - a FIFO or device, whose read could block or never end; and
// ErrTooLarge for a credential longer than MaxLength. Close the Credential once used.
func ReadLoadedCredential(name, credentialsDirectory string) (*Credential, error) {
	path, err := loadedCredentialPath(name, credentialsDirectory)
	if err != nil || path == "" {
		return nil, err
	}
	return readLoadedCredentialFile(path)
}

// loadedCredentialPath is where the loaded credential name would be; empty when there is no
// credentials directory.
func loadedCredentialPath(name, credentialsDirectory string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	directory := credentialsDirectory
	if directory == "" {
		directory = os.Getenv(CredentialsDirectoryVariable)
	}
	if directory == "" {
		return "", nil
	}
	if err := checkCredentialsDirectory(directory); err != nil {
		return "", err
	}
	return filepath.Join(directory, name), nil
}

// checkCredentialsDirectory refuses a credentials directory that isn't an absolute path: systemd
// always names one under /run, and a relative one would be found from whatever the working
// directory happens to be.
func checkCredentialsDirectory(directory string) error {
	if !filepath.IsAbs(directory) {
		return fmt.Errorf("%w: the credentials directory must be an absolute path, not '%s'", ErrInvalidArgument, directory)
	}
	return nil
}

func checkName(name string) error {
	if !IsValidName(name) {
		return fmt.Errorf("%w: '%s' isn't a credential name: 1-%d ASCII letters, digits, '.', '_' and '-', not starting with '-'",
			ErrInvalidName, name, MaxNameLength)
	}
	return nil
}

func checkPath(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("%w: the credential file's path must be absolute, not '%s'", ErrInvalidArgument, path)
	}
	return nil
}

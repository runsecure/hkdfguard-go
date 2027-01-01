package pipeline

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache/filepersecret"
)

// KeySeparator separates a secret's name from the key it reads: "prod/app#password".
const KeySeparator = '#'

// FileNameSeparator replaces each '/' and '#' of a secret name in its file name.
const FileNameSeparator = "__"

// The modes a folder WriteProtectedSecretFiles creates, and a file it creates, are given before the
// umask: only encrypted values are written, but cache/filepersecret refuses a folder or file anyone
// but administrators and the principals it trusts can modify.
const (
	folderMode = 0o755
	fileMode   = 0o644
)

// SecretStore is the one thing a Writer needs of a secret store: a call that reads one secret by
// name - never a listing - and the rule for which names it can hold.
type SecretStore interface {
	// IsValidName reports whether the store can hold a secret named name - the part of a secret
	// name before any KeySeparator. A secret name whose name it rejects is refused by New.
	IsValidName(name string) bool

	// ReadSecret reads the one secret named name and encrypts the value each of secret.Requests()
	// asks for, through secret's Protect methods - or returns nil without doing so when it doesn't
	// exist. Any other failure is returned. A request left without a value is reported missing. It
	// must honour ctx.
	ReadSecret(ctx context.Context, name string, secret *Secret) error
}

// Options are a Writer's settings; the zero value reads a secret's whole value for a name without a
// key.
type Options struct {
	// DefaultKey is the key a name without one reads, for a store whose secrets are all sets of keys
	// (HashiCorp Vault's KV); "" - the default - when such a name reads the secret's whole value. It
	// must not hold KeySeparator.
	DefaultKey string

	// AllowPartial lets the secrets a pull found be written when it found no value for some of the
	// others (PullSecrets returned a *MissingSecretsError). By default every write then fails with
	// ErrIncomplete, since a host given the set would run with some secrets missing.
	AllowPartial bool
}

// SecretRequest is one secret name a Writer pulls: what to read, and the file it is written as.
type SecretRequest struct {
	// SecretName is the name as it was given, key and all.
	SecretName string

	// Key is the key to read; "" for the secret's whole value.
	Key string

	// FileName is the file it is written as, and the name its value is bound to.
	FileName string
}

// Writer is the hkdfguard.SecretPipelineWriter over one secret store - the Go port of the .NET
// SecretPipelineWriter: see the package documentation. The store supplies only IsValidName and
// ReadSecret; naming, grouping, encrypting, keeping and writing are the Writer's. It isn't safe for
// concurrent use.
type Writer struct {
	protector hkdfguard.PipelineValueEncryptor
	store     SecretStore

	// The secrets to pull, by the store's name, each read once for its whole value and its keys; and
	// those names in the order they were first given.
	requests map[string][]SecretRequest
	order    []string

	// Each secret's encrypted, formatted value, by file name.
	protected map[string]string
	pulled    bool
	closed    bool

	allowPartial bool
	missing      int // how many of the secrets named the last pull found no value for
}

var _ hkdfguard.SecretPipelineWriter = (*Writer)(nil)

// New returns a Writer pulling secretNames from store, every value encrypted by protector. The
// protector is the caller's: the writer never closes it. secretNames is copied: a later change to
// the slice isn't seen. Each is a name the store can hold, optionally followed by KeySeparator and
// the key to read: "prod/app#password" reads the password key of the secret prod/app, and a name
// without a key reads options.DefaultKey, or the secret's whole value when there is none.
//
// It fails with ErrInvalidArgument when protector or store is nil; secretNames is empty, or holds a
// name the store can't hold, an empty key, a name whose file name (see FileName) isn't one
// cache/filepersecret can read (see filepersecret.IsValidName), or two names with the same file name
// ignoring case; or options.DefaultKey holds KeySeparator.
//
// So that no two names can make one file name, a name is also refused when it holds "__" anywhere
// (N1); has '_' beside a '/' or KeySeparator - "_/", "/_", "_#" or "#_" (N2); has an empty part -
// its store name starts or ends with '/', or holds "//" (N3); or has '/' or KeySeparator in its key
// (N4). Then a run of one '_' in a file name is the name's own and a run of two is a separator, and
// only "a/b" and "a#b" still share a file name: refused together in one list, and kept apart across
// runs by WriteProtectedSecretFiles' ReplaceExisting(false).
func New(protector hkdfguard.PipelineValueEncryptor, secretNames []string, store SecretStore, options Options) (*Writer, error) {
	switch {
	case protector == nil:
		return nil, invalidArgument("a pipeline data protector is required")
	case store == nil:
		return nil, invalidArgument("a secret store is required")
	case strings.IndexByte(options.DefaultKey, KeySeparator) >= 0:
		return nil, invalidArgument("the default key '%s' isn't a key", options.DefaultKey)
	case len(secretNames) == 0:
		return nil, invalidArgument("no secrets are named")
	}

	w := &Writer{protector: protector, store: store, requests: map[string][]SecretRequest{}, protected: map[string]string{}, allowPartial: options.AllowPartial}
	fileNames := map[string]struct{}{}
	for _, secretName := range secretNames {
		name, key, hasKey := strings.Cut(secretName, string(KeySeparator))
		if !hasKey {
			key = options.DefaultKey
		}
		if name == "" || !store.IsValidName(name) || (hasKey && key == "") {
			return nil, invalidArgument("'%s' isn't a secret name this store can hold, with a key after '%c' if any", secretName, KeySeparator)
		}
		if reason := ambiguousName(secretName, name, key, hasKey); reason != "" {
			return nil, invalidArgument("'%s' %s, so its file name could be another secret name's", secretName, reason)
		}
		fileName := FileName(secretName)
		if !filepersecret.IsValidName(fileName) {
			return nil, invalidArgument("'%s' can't be written as a file: its file name '%s' must be 1-%d ASCII letters, digits, '-', '_' and '.', neither starting nor ending with '.', and not a name Windows reserves for a device (CON, PRN, AUX, NUL, COM0-9, LPT0-9)",
				secretName, fileName, filepersecret.MaxNameLength)
		}
		// File names are found ignoring case on Windows and macOS, so two differing only in case are one.
		folded := strings.ToLower(fileName)
		if _, taken := fileNames[folded]; taken {
			return nil, invalidArgument("'%s' would be written as '%s', as another secret named is", secretName, fileName)
		}
		fileNames[folded] = struct{}{}

		if _, seen := w.requests[name]; !seen {
			w.order = append(w.order, name)
		}
		w.requests[name] = append(w.requests[name], SecretRequest{SecretName: secretName, Key: key, FileName: fileName})
	}
	return w, nil
}

// ambiguousName is why a secret name breaks one of the rules N1-N4 that keep file names apart (see
// New), or "".
func ambiguousName(secretName, name, key string, hasKey bool) string {
	separator := string(KeySeparator)
	switch {
	case strings.Contains(secretName, FileNameSeparator):
		return "holds \"" + FileNameSeparator + "\" (N1)"
	case strings.Contains(secretName, "_/") || strings.Contains(secretName, "/_") ||
		strings.Contains(secretName, "_"+separator) || strings.Contains(secretName, separator+"_"):
		return "has '_' beside a '/' or '" + separator + "' (N2)"
	case strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//"):
		return "has an empty part: its store name starts or ends with '/', or holds \"//\" (N3)"
	case hasKey && strings.ContainsAny(key, "/"+separator):
		return "has '/' or '" + separator + "' in its key (N4)"
	}
	return ""
}

// FileName is the file a secret name is written as: the name with every '/' and KeySeparator
// replaced by FileNameSeparator - "prod/app#password" is prod__app__password - and the name its
// value is bound to, so the one to look it up by in cache/filepersecret.
func FileName(secretName string) string {
	return strings.NewReplacer("/", FileNameSeparator, string(KeySeparator), FileNameSeparator).Replace(secretName)
}

// ProtectedSecrets implements hkdfguard.SecretPipelineWriter: a copy of every secret pulled, by file
// name, its value encrypted and formatted as its file will hold it.
func (w *Writer) ProtectedSecrets() map[string]string { return maps.Clone(w.protected) }

// PullSecrets reads every secret named in New from the store and encrypts each value, keeping it in
// ProtectedSecrets - replacing whatever an earlier pull kept. All of them are read before any
// missing one is reported: a secret that doesn't exist, or has no such key, or whose value there is
// empty or isn't a value, fails the pull with a *MissingSecretsError (ErrSecretNotFound) naming
// every one, and every other secret is kept, though none is written unless Options.AllowPartial is
// set. Any other failure the store's ReadSecret returns, or
// ctx ending, is returned as it is, and nothing is kept.
func (w *Writer) PullSecrets(ctx context.Context) error {
	clear(w.protected)
	w.pulled = false
	w.missing = 0

	pulled := map[string]string{}
	for _, name := range w.order {
		if err := ctx.Err(); err != nil {
			return err
		}
		requests := w.requests[name]
		secret := &Secret{protector: w.protector, requests: requests, values: map[string]string{}}
		if err := w.store.ReadSecret(ctx, name, secret); err != nil {
			return err
		}
		for _, request := range requests {
			if value, ok := secret.values[request.FileName]; ok {
				pulled[request.FileName] = value
			}
		}
	}
	w.protected = pulled
	w.pulled = true

	var missing []string
	for _, name := range w.order {
		for _, request := range w.requests[name] {
			if _, ok := pulled[request.FileName]; !ok {
				missing = append(missing, request.SecretName)
			}
		}
	}
	w.missing = len(missing)
	if len(missing) > 0 {
		return &MissingSecretsError{SecretNames: missing}
	}
	return nil
}

// WriteProtectedSecretFiles writes every secret in ProtectedSecrets as a file in folderPath -
// absolute or relative to the working directory - creating the folder if it doesn't exist: the file
// named for it, holding its encrypted, formatted value as UTF-8, without a byte order mark. By
// default a file already there by that name is replaced; any other file is left as it is.
//
// With hkdfguard.ReplaceExisting(false), nothing is written if any of the file names is already in
// the folder - as a file, folder, link or anything else, ignoring ASCII case: it fails with an error
// wrapping fs.ErrExist that names them. Each file is then put in place by a hard link that refuses
// an existing name (or, where the filesystem has no hard links, an exclusive create), so a file that
// appears after the check isn't replaced either. Use it when more than one run writes into one
// folder: "a/b" and "a#b", say, from two runs both write a__b.
//
// Every file is written inside the folder through an os.Root, so a symbolic link, junction or mount
// point planted in the folder can't redirect a write outside it, and atomically: to a temporary
// file beside it, flushed, then renamed over the name, which replaces a planted link rather than
// writing through it, and leaves the previous file whole if the process stops part-way.
//
// The folder must be one only this user and the administrators can change, as
// securefile.VerifyPrivateFolder checks: on Linux and macOS owned by this user or root and writable by
// no one else, as every folder above it must be (a root-owned sticky one such as /tmp aside); and
// nowhere a symbolic link or junction. On Windows its owner and access control list decide, and those
// of the folders above it: one made directly under a drive's root, which usually lets every signed-in
// user modify it, is refused. Otherwise nothing is written and the error wraps
// securefile.ErrUntrusted.
//
// Each file is atomic; the set is not. Files are written one at a time, so a failure or a stop
// part-way leaves the folder holding some files from this write beside others from an earlier one,
// which a reader may then take for one set. Where a set must change all at once, write one file
// with WriteJSONSecrets, or write into a new folder and rename it into place (or switch a link to
// it) once this returns.
//
// Only encrypted values are written, but cache/filepersecret refuses a folder or file anyone but
// administrators and the principals it trusts can modify: write them where the deployment can set
// that. A folder made here is given mode 0755 and a file 0644, less
// the umask. A replaced file is a new file: it keeps the old one's permission bits, but not its
// owner or any ACL set on it, and inherits the folder's ACL where the platform has them.
//
// It fails with ErrInvalidArgument when folderPath is empty, and with ErrNotPulled when no pull
// has completed, ErrIncomplete after one that found secrets missing (see Options.AllowPartial);
// and as the filesystem does.
func (w *Writer) WriteProtectedSecretFiles(folderPath string, options ...hkdfguard.WriteFilesOption) error {
	settings := hkdfguard.NewWriteFilesSettings(options...)
	if folderPath == "" {
		return invalidArgument("a folder path is required")
	}
	if err := w.requirePulled(); err != nil {
		return err
	}
	folder, err := filepath.Abs(folderPath)
	if err != nil {
		return err
	}
	root, err := openFolderRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	fileNames := slices.Sorted(maps.Keys(w.protected))
	if !settings.ReplaceExisting {
		if err := requireAbsent(root, folder, fileNames); err != nil {
			return err
		}
	}
	for _, fileName := range fileNames {
		if err := writeInRoot(root, fileName, []byte(w.protected[fileName]), settings.ReplaceExisting); err != nil {
			return err
		}
	}
	return nil
}

// WriteJSONSecrets writes every secret in ProtectedSecrets to one JSON file at filePath - absolute
// or relative to the working directory - creating its folder if it doesn't exist: a single object
// with a member per secret, its file name mapped to its encrypted, formatted value, in ordinal
// file-name order, as UTF-8 without a byte order mark - the file cache/jsonsecretsfile reads. Each
// value is bound to its member's name, as it is to its file name in WriteProtectedSecretFiles. A
// file already there is replaced.
//
// The layout is the .NET port's, byte for byte: indented by two spaces, a space after each colon,
// no line ending after the closing brace, and - as .NET's Utf8JsonWriter writes it - lines ending
// "\r\n" on Windows and "\n" elsewhere. Nothing is escaped that needn't be: '+', '<', '>' and '&'
// are written as they are.
//
// The file is written as WriteProtectedSecretFiles writes each of its files: through an os.Root
// opened on its folder, atomically, by renaming a temporary file over it. A folder made here is
// given mode 0755 and the file 0644, less the umask. A replaced file is a new file: it keeps the old
// one's permission bits, but not its owner or any ACL set on it. It fails with ErrInvalidArgument
// when filePath is empty, and with
// ErrNotPulled when no pull has completed, ErrIncomplete after one that found secrets missing (see
// Options.AllowPartial); with securefile.ErrUntrusted when its folder isn't one only
// this user and the administrators can change; and as the filesystem does.
func (w *Writer) WriteJSONSecrets(filePath string) error {
	if filePath == "" {
		return invalidArgument("a file path is required")
	}
	if err := w.requirePulled(); err != nil {
		return err
	}
	path, err := filepath.Abs(filePath)
	if err != nil {
		return err
	}
	root, err := openFolderRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	return writeInRoot(root, filepath.Base(path), w.jsonSecrets(), true)
}

// WriteJSONSecretsTo writes every secret in ProtectedSecrets to destination as the JSON object
// WriteJSONSecrets would write, byte for byte - for a remote command to store, e.g. the stdin of
// "ssh -T host sudo -n tee /etc/app/secrets.json". destination is flushed, when it has a
// Flush() error method, and left open: close it afterwards, so the remote command sees the end of
// its input.
//
// It fails with ErrInvalidArgument when destination is nil, with ErrNotPulled when no pull has
// completed, ErrIncomplete after one that found secrets missing (see Options.AllowPartial), with
// ctx's error when ctx has ended (nothing is written), and with the error the write or flush
// returns.
func (w *Writer) WriteJSONSecretsTo(ctx context.Context, destination io.Writer) error {
	if err := w.checkDestination(ctx, destination); err != nil {
		return err
	}
	if _, err := destination.Write(w.jsonSecrets()); err != nil {
		return err
	}
	return flush(destination)
}

// WriteProtectedSecretFilesTo writes every secret in ProtectedSecrets to destination as a tar
// archive of the files WriteProtectedSecretFiles would write - for a remote tar to unpack, e.g. the
// stdin of "ssh -T host sudo -n tar -x --no-same-owner -f - -C folder". The archive is PAX, which
// GNU tar and bsdtar (macOS, and Windows' tar.exe) both read: one regular file per secret, in
// ordinal file-name order, mode 0644 and modified now - the values are encrypted, and only who may
// write them matters to cache/filepersecret; with --no-same-owner they belong to whoever unpacks
// them. destination is flushed, when it has a Flush() error method, and left open: close it
// afterwards, so tar sees the end of its input.
//
// The remote tar replaces files itself: ReplaceExisting(false) has no stream form. To keep one run
// from replacing another's files, unpack into a folder just emptied, or use GNU tar's
// --keep-old-files.
//
// It fails with ErrInvalidArgument when destination is nil, with ErrNotPulled when no pull has
// completed, ErrIncomplete after one that found secrets missing (see Options.AllowPartial), with
// ctx's error when ctx ends before the archive is written (every write checks it, so part of the
// archive may have been written), and with the error a write or the flush returns.
func (w *Writer) WriteProtectedSecretFilesTo(ctx context.Context, destination io.Writer) error {
	if err := w.checkDestination(ctx, destination); err != nil {
		return err
	}
	modified := time.Now().UTC()
	archive := tar.NewWriter(contextWriter{ctx: ctx, w: destination})
	for _, fileName := range slices.Sorted(maps.Keys(w.protected)) {
		value := w.protected[fileName]
		header := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     fileName,
			Mode:     fileMode,
			Size:     int64(len(value)),
			ModTime:  modified,
			Format:   tar.FormatPAX,
		}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		if _, err := io.WriteString(archive, value); err != nil {
			return err
		}
	}
	// Writes the archive's end; destination is never closed.
	if err := archive.Close(); err != nil {
		return err
	}
	return flush(destination)
}

// jsonNewLine is what .NET's Utf8JsonWriter ends each line with when indenting: Environment.NewLine.
var jsonNewLine = newLineFor(runtime.GOOS)

func newLineFor(goos string) string {
	if goos == "windows" {
		return "\r\n"
	}
	return "\n"
}

// jsonSecrets is the secrets object, laid out as .NET's Utf8JsonWriter writes it indented with
// relaxed escaping: "{}" when there are none.
func (w *Writer) jsonSecrets() []byte {
	if len(w.protected) == 0 {
		return []byte("{}")
	}
	var out bytes.Buffer
	out.WriteByte('{')
	for i, fileName := range slices.Sorted(maps.Keys(w.protected)) {
		if i > 0 {
			out.WriteByte(',')
		}
		out.WriteString(jsonNewLine + "  ")
		writeJSONString(&out, fileName)
		out.WriteString(": ")
		writeJSONString(&out, w.protected[fileName])
	}
	out.WriteString(jsonNewLine + "}")
	return out.Bytes()
}

// writeJSONString writes s as a JSON string. The values are formatted ciphertext (base64) and the
// names [A-Za-z0-9._-], so nothing in them needs escaping; HTML escaping is off, so '+', '<', '>'
// and '&' are written as they are, as .NET's relaxed escaping writes them. A string always
// encodes, so the encoder can't fail.
func writeJSONString(out *bytes.Buffer, s string) {
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(s)
	out.Truncate(out.Len() - 1) // Encode ends the value with a newline
}

// checkDestination is the To methods' shared refusal, before anything is written: a nil
// destination, no completed pull, or an ended ctx.
func (w *Writer) checkDestination(ctx context.Context, destination io.Writer) error {
	if destination == nil {
		return invalidArgument("a destination is required")
	}
	if err := w.requirePulled(); err != nil {
		return err
	}
	return ctx.Err()
}

// requirePulled fails with ErrNotPulled until a pull has completed, and with ErrIncomplete after one
// that found some secrets missing, unless Options.AllowPartial is set.
func (w *Writer) requirePulled() error {
	if !w.pulled {
		return ErrNotPulled
	}
	if w.missing > 0 && !w.allowPartial {
		return fmt.Errorf("%w: %d missing, so nothing was written. Fix the store and pull again, or set Options.AllowPartial to deliver what was found", ErrIncomplete, w.missing)
	}
	return nil
}

// flush flushes destination when it can be flushed: a *bufio.Writer, say.
func flush(destination io.Writer) error {
	if flusher, ok := destination.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

// contextWriter fails every write once ctx has ended, so a long archive stops part-way.
type contextWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c contextWriter) Write(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(b)
}

// Close releases the store's connection, when the store is an io.Closer; the protector is left as
// it is. Only the first call closes the store.
func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if closer, ok := w.store.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

package native

import (
	"bytes"
	"slices"
	"strings"
)

// The Linux loader's decisions, kept free of system calls (they are passed in) so they can be
// checked against simulated filesystems on any platform. The loader (kms_linux.go) loads the
// library from its package's install location and nowhere else. The library receives every
// plaintext DEK, and the tpm2-tss library it loads receives every ECDH shared secret, so loading an
// impostor of either would hand over every key:
//
//  1. Location. The file the libhkdfguard1 package installs: the Debian multiarch directory if it
//     is there, otherwise /usr/lib64 (the RPM packages). Only "nothing is there" moves on to the
//     next location; a path that can't be examined is refused.
//  2. Path integrity. Every directory walked through, every symbolic link followed, and the file
//     itself must be owned by root, and no directory or file may be writable by its group or by
//     others. Symbolic links are followed component by component, each checked where it lies.
//  3. Environment. The library's dependencies are found by name: through LD_LIBRARY_PATH, and after
//     LD_PRELOAD and LD_AUDIT objects that can interpose on any symbol. So every location those
//     name must pass the same path checks, and none may be relative, empty (the working directory)
//     or use $ORIGIN-style substitutions - in both the environment the process started with
//     (/proc/self/environ, what the dynamic linker read) and the current one. So must every folder
//     on the executable's own DT_RPATH, which the linker searches before LD_LIBRARY_PATH for a
//     dlopen'ed library's dependencies when the executable has no DT_RUNPATH ($ORIGIN taken as the
//     executable's folder).
//  4. What would be loaded. Before dlopen, the process's own dynamic linker is asked, in list mode
//     (ld.so --list, the mechanism ldd uses), where it would find every object the library pulls
//     in, under the LD_LIBRARY_PATH and LD_PRELOAD the process started with. List mode resolves
//     exactly as dlopen would - RUNPATH, ld.so.cache and all - but runs none of the libraries'
//     code, so every path it reports must pass the path checks before any of it can run here. A
//     name it can't find refuses the load.
//  5. What was loaded. After dlopen, dladdr must place the library's export in the verified file,
//     and every object in its dependency closure (each file's DT_NEEDED entries) must be bound to a
//     file that passes the path checks. This catches what list mode can't see: a dependency name
//     the process had already bound to some other object before the library was loaded.
//  6. Version. The library must be at least linuxMinimumLibraryVersion, by the version it states in
//     its own ELF note, or, for a release before 0.9.5, which has none, by its installed package's:
//     as dpkg records libhkdfguard1, or else as rpm reports the package that owns the file
//     (linuxversion.go) - checked before dlopen, so an older release's code never runs here. A
//     library with neither is refused.
//
// The library is not content-pinned: a release's authenticity is verified with Sigstore/cosign when
// the package is installed, so path integrity is what the loader enforces. The version in rule 6
// is therefore the file's own or its package's, on root's word - the same word its location rests on.
//
// What rule 5 can't do. dlopen runs the library's and its dependencies' initializers (ELF
// constructors, DT_INIT and DT_INIT_ARRAY) before it returns, so the checks after it find a
// substitution only once the substituted code has run; unloading it then doesn't undo what it did.
// Rules 1-4 and 6 are what keep foreign code from running: they hold before dlopen, on files only
// root can change. Rule 5 catches what got past them - an object bound some other way - not code
// already running as root, who needs no race to control this process.
//
// Out of reach here: the tpm2-tss TCTI module is loaded later, by name (the environment check
// covers it), and Go-level injection (a replaced binary, a debugger) is the host's to prevent.

const (
	linuxFileName       = "libhkdfguard.so.1"
	linuxLib64Directory = "/usr/lib64"

	// The dynamic-linker variables that decide where, or what, it loads.
	envLibraryPath = "LD_LIBRARY_PATH"
	envPreload     = "LD_PRELOAD"
	envAudit       = "LD_AUDIT"

	// linuxMaxSymbolicLinks is the kernel's own limit on symbolic links followed in one lookup.
	linuxMaxSymbolicLinks = 40
)

// linuxCandidatePaths returns where the package may have installed the library for a process of
// goarch, in the order they are tried.
func linuxCandidatePaths(goarch string) ([]string, error) {
	var triplet string
	switch goarch {
	case "amd64":
		triplet = "x86_64-linux-gnu"
	case "arm64":
		triplet = "aarch64-linux-gnu"
	default:
		return nil, unsupported("The HkdfGuard native KMS library is built for amd64 and arm64 Linux only; this process is %s.", goarch)
	}
	return []string{"/usr/lib/" + triplet + "/" + linuxFileName, linuxLib64Directory + "/" + linuxFileName}, nil
}

// linuxChoosePath returns the first candidate that exists. probe is statx's result for a path: 0
// if it exists, else the errno - so "can't look" is never mistaken for "not there".
func linuxChoosePath(candidates []string, probe func(string) int) (string, error) {
	for _, candidate := range candidates {
		switch errno := probe(candidate); errno {
		case 0:
			return candidate, nil
		case errnoENOENT, errnoENOTDIR:
			continue
		default:
			return "", untrusted("Could not tell whether the HkdfGuard native library '%s' exists (statx failed with errno %d); refusing to guess or to fall back to another location.", candidate, errno)
		}
	}

	quoted := make([]string, len(candidates))
	for i, c := range candidates {
		quoted[i] = "'" + c + "'"
	}
	return "", notInstalled("The HkdfGuard native KMS library is not installed. Install the libhkdfguard1 package (hkdfguard-libs on RPM distributions); it is loaded only from %s.", strings.Join(quoted, " or "))
}

// statusFunc is an lstat-style status of a path: found is false when nothing is there (ENOENT,
// ENOTDIR); err reports any other failure, such as EACCES.
type statusFunc func(path string) (status fileStatus, found bool, err error)

// readLinkFunc is a symbolic link's stored target; ok is false if it can't be read.
type readLinkFunc func(path string) (target string, ok bool)

// linuxResolveTrusted resolves path the way the kernel would, checking everything it passes
// through: every directory and the final object must be owned by root and writable by neither
// group nor others, and every symbolic link must be owned by root (its target is then resolved and
// checked in turn). It returns the resolved path, which contains no symbolic links.
//
// When allowMissing is true, a path that runs into a missing component returns found == false
// instead of an error: everything up to it was checked, so only root could create what is missing.
func linuxResolveTrusted(path string, expected fileType, getStatus statusFunc, readLink readLinkFunc, allowMissing bool) (resolved string, found bool, err error) {
	if !strings.HasPrefix(path, "/") {
		return "", false, untrusted("'%s' is not an absolute path; the HkdfGuard native library and its dependencies are only trusted at absolute paths.", path)
	}

	root, rootFound, err := getStatus("/")
	if err != nil {
		return "", false, err
	}
	if !rootFound {
		return "", false, untrusted("'/' could not be examined.")
	}
	if err := linuxRequireRootControlled("/", root); err != nil {
		return "", false, err
	}

	// pending is a stack of path components still to walk; the next is at the end.
	var pending []string
	pending = pushComponents(pending, path)
	resolved = "/"
	resolvedType := fileDirectory
	linksFollowed := 0

	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if name == "" || name == "." {
			continue
		}
		if resolvedType != fileDirectory {
			return "", false, untrusted("'%s' runs through '%s', which is not a directory.", path, resolved)
		}
		if name == ".." {
			// resolved never contains a symbolic link, so its parent is its lexical parent.
			resolved = linuxParentOf(resolved)
			continue
		}

		candidate := "/" + name
		if resolved != "/" {
			candidate = resolved + "/" + name
		}
		status, ok, err := getStatus(candidate)
		if err != nil {
			return "", false, err
		}
		if !ok {
			if allowMissing {
				return "", false, nil
			}
			return "", false, untrusted("'%s' does not exist (resolving '%s').", candidate, path)
		}

		if status.typ == fileSymlink {
			if status.uid != 0 {
				return "", false, untrusted("'%s' is a symbolic link owned by uid %d; only links owned by root are followed (resolving '%s').", candidate, status.uid, path)
			}
			linksFollowed++
			if linksFollowed > linuxMaxSymbolicLinks {
				return "", false, untrusted("'%s' follows more than %d symbolic links.", path, linuxMaxSymbolicLinks)
			}

			target, ok := readLink(candidate)
			if !ok {
				return "", false, untrusted("'%s' could not be read as a symbolic link.", candidate)
			}
			if strings.HasPrefix(target, "/") {
				resolved = "/"
			}
			pending = pushComponents(pending, target)
			continue
		}

		if err := linuxRequireRootControlled(candidate, status); err != nil {
			return "", false, err
		}
		resolved = candidate
		resolvedType = status.typ
	}

	if resolvedType != expected {
		return "", false, untrusted("'%s' resolves to '%s', which is a %s, not a %s.", path, resolved, resolvedType, expected)
	}
	return resolved, true, nil
}

func linuxRequireRootControlled(path string, status fileStatus) error {
	if status.uid != 0 {
		return untrusted("'%s' is owned by uid %d; the HkdfGuard native library and its dependencies are only trusted in locations owned by root.", path, status.uid)
	}
	if status.perm&(permGroupWrite|permOtherWrite) != 0 {
		return untrusted("'%s' is writable by its group or by every user; the HkdfGuard native library and its dependencies are only trusted in locations only root can modify.", path)
	}
	return nil
}

// pushComponents pushes path's components so the first one is popped next.
func pushComponents(pending []string, path string) []string {
	components := strings.Split(path, "/")
	for i := len(components) - 1; i >= 0; i-- {
		pending = append(pending, components[i])
	}
	return pending
}

func linuxParentOf(path string) string {
	slash := strings.LastIndexByte(path, '/')
	if slash <= 0 {
		return "/"
	}
	return path[:slash]
}

// linuxReadEnvironment returns every value each dynamic-linker variable has had: in the
// environment the process started with (initialEnvironment, /proc/self/environ's NUL-separated
// block, or nil if it couldn't be read) and in the current one (lookupEnv, as os.LookupEnv).
func linuxReadEnvironment(lookupEnv func(string) (string, bool), initialEnvironment []byte) map[string][]string {
	names := []string{envLibraryPath, envPreload, envAudit}
	values := make(map[string][]string, len(names))
	for _, name := range names {
		values[name] = []string{}
	}

	for _, entry := range bytes.Split(initialEnvironment, []byte{0}) {
		name, value, ok := strings.Cut(string(entry), "=")
		if !ok || name == "" {
			continue
		}
		if list, tracked := values[name]; tracked {
			values[name] = append(list, value)
		}
	}

	for _, name := range names {
		if value, ok := lookupEnv(name); ok && !slices.Contains(values[name], value) {
			values[name] = append(values[name], value)
		}
	}
	return values
}

// linuxVerifyEnvironment requires every location the dynamic-linker variables could make it load
// from to pass the path checks. resolveTrusted is linuxResolveTrusted with missing paths allowed.
func linuxVerifyEnvironment(environment map[string][]string, resolveTrusted func(path string, expected fileType) error) error {
	// An empty LD_LIBRARY_PATH is ignored by the dynamic linker; an empty entry within one is the
	// working directory.
	for _, value := range environment[envLibraryPath] {
		if value == "" {
			continue
		}
		for _, entry := range splitAny(value, ":;") {
			if entry == "" {
				return linuxUntrustedVariable(envLibraryPath, value, "an empty entry, which means the working directory")
			}
			if err := linuxVerifyVariableLocation(envLibraryPath, value, entry, fileDirectory, resolveTrusted); err != nil {
				return err
			}
		}
	}

	// Objects to preload or audit: separated by spaces or colons (LD_PRELOAD), or colons
	// (LD_AUDIT). A bare name is found by the same search as any dependency, which the
	// LD_LIBRARY_PATH check above already covers.
	for _, variable := range []struct{ name, separators string }{{envPreload, " :"}, {envAudit, ":"}} {
		for _, value := range environment[variable.name] {
			for _, entry := range splitAny(value, variable.separators) {
				if entry == "" {
					continue
				}
				if strings.ContainsAny(entry, "/$") {
					if err := linuxVerifyVariableLocation(variable.name, value, entry, fileRegular, resolveTrusted); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// splitAny splits s at every character in separators, keeping empty fields.
func splitAny(s, separators string) []string {
	var fields []string
	for {
		i := strings.IndexAny(s, separators)
		if i < 0 {
			return append(fields, s)
		}
		fields = append(fields, s[:i])
		s = s[i+1:]
	}
}

func linuxVerifyVariableLocation(variable, value, entry string, expected fileType, resolveTrusted func(string, fileType) error) error {
	if strings.Contains(entry, "$") {
		return linuxUntrustedVariable(variable, value, "'"+entry+"', which uses a dynamic string token ($ORIGIN, $LIB or $PLATFORM) that can't be checked in advance")
	}
	if !strings.HasPrefix(entry, "/") {
		return linuxUntrustedVariable(variable, value, "'"+entry+"', which is relative to the working directory")
	}
	if err := resolveTrusted(entry, expected); err != nil {
		return untrustedCause(err, "%s ('%s') names '%s', which the dynamic linker could load the HkdfGuard native library's dependencies from. Remove it from %s, or make it a location only root can modify", variable, value, entry, variable)
	}
	return nil
}

func linuxUntrustedVariable(variable, value, what string) error {
	return untrusted("%s ('%s') contains %s; the dynamic linker could load the HkdfGuard native library's dependencies from there. Refusing to load it.", variable, value, what)
}

// linuxVerifyExecutableSearchPath requires every folder on the executable's DT_RPATH to pass the
// path checks. When it has no DT_RUNPATH, the dynamic linker searches its DT_RPATH for the
// dependencies of every object without a DT_RUNPATH of its own - a library dlopen loads, and what
// that pulls in, included - before LD_LIBRARY_PATH; list mode, which runs the library as its own
// program, never sees it. $ORIGIN is the executable's folder; any other token, a relative folder or
// an empty entry (the working directory) is refused. executable is its real path (/proc/self/exe);
// resolveTrusted is linuxResolveTrusted with missing paths allowed.
func linuxVerifyExecutableSearchPath(executable string, paths elfSearchPaths, resolveTrusted func(path string, expected fileType) error) error {
	// A DT_RUNPATH makes the linker ignore the object's DT_RPATH, for everything it loads.
	if paths.runpath != nil || paths.rpath == nil || *paths.rpath == "" {
		return nil
	}
	rpath := *paths.rpath
	origin := "/"
	if slash := strings.LastIndexByte(executable, '/'); slash > 0 {
		origin = executable[:slash]
	}
	for _, raw := range strings.Split(rpath, ":") {
		entry := strings.ReplaceAll(strings.ReplaceAll(raw, "${ORIGIN}", origin), "$ORIGIN", origin)
		problem := ""
		switch {
		case entry == "":
			problem = "an empty entry, which means the working directory"
		case strings.Contains(entry, "$"):
			problem = "'" + raw + "', which uses a dynamic string token ($LIB or $PLATFORM) that can't be checked in advance"
		case !strings.HasPrefix(entry, "/"):
			problem = "'" + raw + "', which is relative to the working directory"
		}
		if problem != "" {
			return untrusted("The executable '%s' has a library search path (DT_RPATH '%s') with %s; the dynamic linker could load the HkdfGuard native library's dependencies from there. Refusing to load it.", executable, rpath, problem)
		}
		if err := resolveTrusted(entry, fileDirectory); err != nil {
			return untrustedCause(err, "The executable '%s' has a library search path (DT_RPATH '%s') naming '%s', which the dynamic linker could load the HkdfGuard native library's dependencies from. Make it a location only root can modify", executable, rpath, entry)
		}
	}
	return nil
}

// linuxListingEnvironment is the whole environment the dynamic linker's list mode runs with: the
// LD_LIBRARY_PATH and LD_PRELOAD the process started with (initialEnvironment, /proc/self/environ's
// block) - what dlopen itself uses, since the linker reads them once at startup - and nothing
// else. LD_AUDIT is left out: an audit module is code the list run would execute, and its
// locations were already checked before this runs.
func linuxListingEnvironment(initialEnvironment []byte) []string {
	var environment []string
	for _, entry := range bytes.Split(initialEnvironment, []byte{0}) {
		name, _, ok := strings.Cut(string(entry), "=")
		if ok && (name == envLibraryPath || name == envPreload) {
			environment = append(environment, string(entry))
		}
	}
	return environment
}

// linuxParseListing returns every file path in the output of the dynamic linker's list mode, in
// order. Its lines are "\tname => /path (0xaddress)", "\t/path (0xaddress)" (the linker itself and
// preloaded objects), "\tname (0xaddress)" (the vDSO, which has no file) and, on arm64, a bare
// "\t(0xaddress)" (an entry with no name at all, also not a file). A name it couldn't find
// ("=> not found"), or any line in another form, refuses: what can't be read can't be checked.
func linuxParseListing(library, output string) ([]string, error) {
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || linuxIsNamelessEntry(line) {
			continue
		}
		if name, ok := strings.CutSuffix(line, " => not found"); ok {
			return nil, untrusted("The dynamic linker can't find '%s', which '%s' needs; refusing to load it.", name, library)
		}
		open := strings.LastIndex(line, " (0x")
		if open < 0 || !strings.HasSuffix(line, ")") {
			return nil, untrusted("The dynamic linker's list of what '%s' would load has a line this loader doesn't understand ('%s'); refusing to load it.", library, line)
		}
		entry := line[:open]
		if _, path, ok := strings.Cut(entry, " => "); ok {
			entry = path
		}
		if !strings.HasPrefix(entry, "/") {
			if strings.Contains(entry, "/") || strings.Contains(entry, " ") {
				return nil, untrusted("The dynamic linker would load '%s' for '%s', which is not an absolute path; refusing to load it.", entry, library)
			}
			continue // the vDSO: in the kernel, not a file
		}
		paths = append(paths, entry)
	}
	return paths, nil
}

// linuxIsNamelessEntry reports whether line is only "(0x<hex digits>)": an entry with no name and
// no file, which the arm64 dynamic linker lists.
func linuxIsNamelessEntry(line string) bool {
	digits, ok := strings.CutPrefix(line, "(0x")
	if !ok {
		return false
	}
	digits, ok = strings.CutSuffix(digits, ")")
	if !ok || digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// linuxVerifyListing requires every path the dynamic linker's list mode reported to pass the path
// checks (resolveTrusted, as linuxTrustedFile).
func linuxVerifyListing(library string, paths []string, resolveTrusted func(string) (string, error)) error {
	for _, path := range paths {
		if _, err := resolveTrusted(path); err != nil {
			return untrustedCause(err, "Loading '%s' would also load '%s', which is not trusted; nothing was loaded", library, path)
		}
	}
	return nil
}

// linuxVerifyLoadedImage requires that the file the dynamic linker reports having loaded (resolved;
// "" if the library has no probeExport or the linker can't say) is the one that was verified.
func linuxVerifyLoadedImage(expectedPath, loadedPath string) error {
	if loadedPath == "" {
		return untrusted("The library loaded for '%s' has no '%s' export, or the dynamic linker cannot say where it came from; it is not the HkdfGuard native library and has been unloaded.", expectedPath, probeExport)
	}
	if loadedPath != expectedPath {
		return untrusted("The dynamic linker bound '%s' to '%s', a different file; it has been unloaded and the HkdfGuard native library was not loaded.", expectedPath, loadedPath)
	}
	return nil
}

// linuxVerifyDependencies walks the library's dependency closure - each file's DT_NEEDED names,
// then theirs - and requires every one to be bound to a trusted file. loadedPathOf returns the
// path of the already-loaded object a name is bound to (false if none is); resolveTrusted resolves
// a path, failing unless it passes the path checks.
func linuxVerifyDependencies(libraryPath string, readNeeded func(string) ([]string, error), loadedPathOf func(string) (string, bool), resolveTrusted func(string) (string, error)) error {
	visited := map[string]bool{libraryPath: true}
	queue := []string{libraryPath}

	for len(queue) > 0 {
		file := queue[0]
		queue = queue[1:]

		needed, err := readNeeded(file)
		if err != nil {
			return err
		}
		for _, name := range needed {
			loaded, ok := loadedPathOf(name)
			if !ok {
				return untrusted("'%s' depends on '%s', but no loaded object answers to that name; cannot tell where it came from.", file, name)
			}

			resolved, err := resolveTrusted(loaded)
			if err != nil {
				return untrustedCause(err, "The HkdfGuard native library's dependency '%s' (needed by '%s') was loaded from '%s', which is not trusted", name, file, loaded)
			}
			if !visited[resolved] {
				visited[resolved] = true
				queue = append(queue, resolved)
			}
		}
	}
	return nil
}

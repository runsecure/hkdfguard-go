//go:build linux && cgo

package native

/*
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdlib.h>

// The path the dynamic linker recorded for the already-loaded object it would bind soname to, or
// NULL if no such object is loaded. Never loads anything. The returned string belongs to the
// linker's link map; copy it before anything else is unloaded.
static const char* hg_loaded_path(const char* soname, void** handle_out) {
	void* handle = dlopen(soname, RTLD_LAZY | RTLD_NOLOAD);
	*handle_out = handle;
	if (handle == NULL)
		return NULL;

	struct link_map* map = NULL;
	if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL)
		return NULL;
	return map->l_name;
}
*/
import "C"

import (
	"os"
	"runtime"
	"unsafe"
)

// loadPlatformLibrary verifies and loads the Linux native KMS library (see linuxpolicy.go).
func loadPlatformLibrary() (kmsLibrary, error) {
	candidates, err := linuxCandidatePaths(runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	chosen, err := linuxChoosePath(candidates, linuxProbe)
	if err != nil {
		return nil, err
	}

	path, err := linuxTrustedFile(chosen)
	if err != nil {
		return nil, err
	}

	if err := linuxVerifyVersion(path, chosen); err != nil {
		return nil, err
	}

	// What the dynamic linker read when the process started: os.Getenv shows only what the
	// variables are now, and a process can clear LD_PRELOAD or LD_AUDIT after they took effect.
	// Without it the check below would pass on the current environment alone, so an unreadable
	// /proc (not mounted, or hidden by a sandbox) fails the load rather than weakens it.
	initial, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		return nil, untrustedCause(err, "the environment the process started with (/proc/self/environ) can't be read, "+
			"so what the dynamic linker was told to load can't be checked")
	}
	environment := linuxReadEnvironment(os.LookupEnv, initial)
	resolveTrusted := func(p string, expected fileType) error {
		_, _, err := linuxResolveTrusted(p, expected, linuxStatus, linuxReadLink, true)
		return err
	}
	if err := linuxVerifyEnvironment(environment, resolveTrusted); err != nil {
		return nil, err
	}
	executable, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return nil, untrustedCause(err, "Could not tell which executable this process runs, to check its library search path")
	}
	searchPaths, err := elfReadSearchPathsFile("/proc/self/exe")
	if err != nil {
		return nil, untrustedCause(err, "Could not read this process's executable's library search path")
	}
	if err := linuxVerifyExecutableSearchPath(executable, searchPaths, resolveTrusted); err != nil {
		return nil, err
	}
	if err := linuxVerifyBeforeLoading(path, initial); err != nil {
		return nil, err
	}

	handle, err := dlOpen(path)
	if err != nil {
		return nil, untrustedCause(err, "'%s' passed verification but could not be loaded", path)
	}
	library, err := linuxVerifyLoaded(handle, path)
	if err != nil {
		dlClose(handle)
		return nil, err
	}
	return library, nil
}

// linuxVerifyVersion refuses the library at path (found at chosen) unless it is recent enough: by the
// version it states itself, or, for a release too old to, by the package manager's record - dpkg's, or
// where dpkg has none, rpm's (linuxversion.go).
func linuxVerifyVersion(path, chosen string) error {
	stated, found, err := elfReadVersionNoteFile(path)
	if err != nil {
		return untrustedCause(err, "Could not read the version '%s' states", path)
	}
	if found {
		return linuxRequireStatedVersion(path, stated)
	}

	packages, err := linuxReadPackageStatus()
	if err != nil {
		return err
	}
	architecture := linuxPackageArchitecture(runtime.GOARCH)
	version, found := linuxInstalledPackageVersion(packages, linuxPackageName, architecture)
	if !found {
		paths := []string{path}
		if chosen != path {
			paths = append(paths, chosen)
		}
		if version, found, err = linuxRPMVersion(linuxRPMPath, paths, linuxRPMPackageNames); err != nil {
			return err
		}
	}
	return linuxRequirePackageVersion(path, architecture, version, found)
}

// linuxVerifyLoaded checks what the dynamic linker actually mapped - the library itself and its
// whole dependency closure - then binds the library's exports.
func linuxVerifyLoaded(handle unsafe.Pointer, path string) (kmsLibrary, error) {
	loaded := dlImagePath(dlSym(handle, probeExport))
	if loaded != "" {
		resolved, err := linuxTrustedFile(loaded)
		if err != nil {
			return nil, err
		}
		loaded = resolved
	}
	if err := linuxVerifyLoadedImage(path, loaded); err != nil {
		return nil, err
	}
	if err := linuxVerifyDependencies(path, elfReadNeededFile, linuxLoadedPath, linuxTrustedFile); err != nil {
		return nil, err
	}
	return bindDL(handle, describeLinuxStatus)
}

// linuxLoadedPath is the path the dynamic linker recorded for the already-loaded object it would
// bind soname to, and false if no such object is loaded. It never loads anything.
func linuxLoadedPath(soname string) (string, bool) {
	csoname := C.CString(soname)
	defer C.free(unsafe.Pointer(csoname))

	var handle unsafe.Pointer
	cpath := C.hg_loaded_path(csoname, &handle)
	var path string
	if cpath != nil {
		path = C.GoString(cpath)
	}
	if handle != nil {
		// RTLD_NOLOAD still took a reference; give it back.
		C.dlclose(handle)
	}
	return path, path != ""
}

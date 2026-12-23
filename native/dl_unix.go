//go:build (darwin || linux) && cgo

package native

/*
#cgo linux LDFLAGS: -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// The native functions are reached through dlsym'd pointers, so cgo needs these trampolines to
// call them. hkdfguard_encrypt and hkdfguard_decrypt share one shape (char* and uint8_t* are the
// same to the ABI), as do the two wrapped calls and hkdfguard_open_secret_file and
// hkdfguard_generate_and_wrap_dek's (const char*, uint8_t*, int*).
typedef int (*hg_aead_fn)(const char*, const char*, int, const uint8_t*, int, const uint8_t*, int, uint8_t*, int*);
typedef int (*hg_aead_wrapped_fn)(const char*, const uint8_t*, int, int, const uint8_t*, int, const uint8_t*, int, uint8_t*, int*);
typedef int (*hg_string_out_fn)(const char*, uint8_t*, int*);
typedef int (*hg_release_fn)(const char*, const uint8_t*, int);
typedef int (*hg_unwrap_secret_fn)(const char*, const char*, const uint8_t*, int, uint8_t*, int*);
typedef int (*hg_harden_fn)(unsigned int);

static int hg_call_aead(void* fn, const char* service, const char* path, int algorithm,
		const uint8_t* aad, int aad_len, const uint8_t* in, int in_len, uint8_t* out, int* out_len) {
	return ((hg_aead_fn)fn)(service, path, algorithm, aad, aad_len, in, in_len, out, out_len);
}

static int hg_call_aead_wrapped(void* fn, const char* service, const uint8_t* payload, int payload_len, int algorithm,
		const uint8_t* aad, int aad_len, const uint8_t* in, int in_len, uint8_t* out, int* out_len) {
	return ((hg_aead_wrapped_fn)fn)(service, payload, payload_len, algorithm, aad, aad_len, in, in_len, out, out_len);
}

static int hg_call_string_out(void* fn, const char* text, uint8_t* out, int* out_len) {
	return ((hg_string_out_fn)fn)(text, out, out_len);
}

static int hg_call_release(void* fn, const char* service, const uint8_t* payload, int payload_len) {
	return ((hg_release_fn)fn)(service, payload, payload_len);
}

static int hg_call_unwrap_secret(void* fn, const char* service, const char* name, const uint8_t* wrapped, int wrapped_len,
		uint8_t* out, int* out_len) {
	return ((hg_unwrap_secret_fn)fn)(service, name, wrapped, wrapped_len, out, out_len);
}

static int hg_call_harden(void* fn, unsigned int flags) {
	return ((hg_harden_fn)fn)(flags);
}

// dlopen, and on failure dlerror's message copied into message (NUL-terminated, cut to fit), in one
// call: dlerror reports the calling thread's last failure, and between two cgo calls the goroutine
// may move to another thread, or this one may run another dl call.
static void* hg_dlopen(const char* path, int flags, char* message, size_t message_len) {
	void* handle = dlopen(path, flags);
	if (handle == NULL && message_len > 0) {
		const char* error = dlerror();
		if (error == NULL)
			error = "unknown error";
		strncpy(message, error, message_len - 1);
		message[message_len - 1] = 0;
	}
	return handle;
}

// The file the dynamic linker mapped the code at addr from, or NULL if it doesn't know the address.
static const char* hg_image_path(void* addr) {
	Dl_info info;
	if (dladdr(addr, &info) == 0)
		return NULL;
	return info.dli_fname;
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// dlLibrary is a dlopen'd native library and its resolved exports; an export the library lacks is
// nil, and its group is missing from caps.
type dlLibrary struct {
	handle unsafe.Pointer
	caps   Capabilities

	encryptFn, decryptFn               unsafe.Pointer
	generateAndWrapFn                  unsafe.Pointer
	encryptWrappedFn, decryptWrappedFn unsafe.Pointer
	releaseFn                          unsafe.Pointer
	openSecretFileFn, unwrapSecretFn   unsafe.Pointer
	hardenFn                           unsafe.Pointer

	describe func(int32) string
}

// dlOpen maps the library at an absolute path, resolving every symbol now.
func dlOpen(path string) (unsafe.Pointer, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))

	var message [512]C.char
	handle := C.hg_dlopen(cpath, C.RTLD_NOW|C.RTLD_LOCAL, &message[0], C.size_t(len(message)))
	if handle == nil {
		return nil, fmt.Errorf("dlopen('%s') failed: %s", path, C.GoString(&message[0]))
	}
	return handle, nil
}

func dlClose(handle unsafe.Pointer) { C.dlclose(handle) }

// dlSym returns the address of an export, or nil if the library has none of that name.
func dlSym(handle unsafe.Pointer, name string) unsafe.Pointer {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	return C.dlsym(handle, cname)
}

// dlImagePath is dladdr: the path of the file the dynamic linker mapped address from, or "" if it
// doesn't know the address. This is what was loaded, as opposed to what was asked for.
func dlImagePath(address unsafe.Pointer) string {
	if address == nil {
		return ""
	}
	if path := C.hg_image_path(address); path != nil {
		return C.GoString(path)
	}
	return ""
}

// bindDL resolves the exports of an opened, verified library, and records which function groups
// it has (Capabilities). No export is required: a call into a group the library lacks is refused
// without a native call (guarded), so only the features that need it fail. describe is the
// platform's status descriptions.
func bindDL(handle unsafe.Pointer, describe func(int32) string) (*dlLibrary, error) {
	library := &dlLibrary{handle: handle, describe: describe}
	for _, export := range []struct {
		name   string
		target *unsafe.Pointer
	}{
		{"hkdfguard_encrypt", &library.encryptFn},
		{"hkdfguard_decrypt", &library.decryptFn},
		{"hkdfguard_generate_and_wrap_dek", &library.generateAndWrapFn},
		{"hkdfguard_encrypt_wrapped", &library.encryptWrappedFn},
		{"hkdfguard_decrypt_wrapped", &library.decryptWrappedFn},
		{"hkdfguard_wrapped_key_release", &library.releaseFn},
		{"hkdfguard_open_secret_file", &library.openSecretFileFn},
		{"hkdfguard_unwrap_secret", &library.unwrapSecretFn},
		{"hkdfguard_harden_process_with_flags", &library.hardenFn},
	} {
		*export.target = dlSym(handle, export.name)
	}
	library.caps = capabilitiesOf(func(export string) bool { return dlSym(handle, export) != nil })
	return library, nil
}

// bytePointer is a C pointer to b's first byte, or nil for an empty slice: the header takes a NULL
// pointer with a zero length for an empty input.
func bytePointer(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b)))
}

func (l *dlLibrary) capabilities() Capabilities { return l.caps }

func (l *dlLibrary) encrypt(service, keyFilePath string, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	return l.callAEAD(l.encryptFn, service, keyFilePath, algorithm, aad, plaintext, value)
}

func (l *dlLibrary) decrypt(service, keyFilePath string, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	return l.callAEAD(l.decryptFn, service, keyFilePath, algorithm, aad, value, plaintext)
}

func (l *dlLibrary) callAEAD(fn unsafe.Pointer, service, path string, algorithm int32, aad, in, out []byte) (int32, int32) {
	cservice := C.CString(service)
	defer C.free(unsafe.Pointer(cservice))
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))

	outLen := C.int(len(out))
	status := C.hg_call_aead(fn, cservice, cpath, C.int(algorithm),
		bytePointer(aad), C.int(len(aad)), bytePointer(in), C.int(len(in)), bytePointer(out), &outLen)
	runtime.KeepAlive(aad)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	return int32(status), int32(outLen)
}

func (l *dlLibrary) encryptWrapped(service string, payload []byte, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	return l.callAEADWrapped(l.encryptWrappedFn, service, payload, algorithm, aad, plaintext, value)
}

func (l *dlLibrary) decryptWrapped(service string, payload []byte, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	return l.callAEADWrapped(l.decryptWrappedFn, service, payload, algorithm, aad, value, plaintext)
}

func (l *dlLibrary) callAEADWrapped(fn unsafe.Pointer, service string, payload []byte, algorithm int32, aad, in, out []byte) (int32, int32) {
	cservice := C.CString(service)
	defer C.free(unsafe.Pointer(cservice))

	outLen := C.int(len(out))
	status := C.hg_call_aead_wrapped(fn, cservice, bytePointer(payload), C.int(len(payload)), C.int(algorithm),
		bytePointer(aad), C.int(len(aad)), bytePointer(in), C.int(len(in)), bytePointer(out), &outLen)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(aad)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	return int32(status), int32(outLen)
}

func (l *dlLibrary) generateAndWrapDEK(service string, payload []byte) (int32, int32) {
	return l.callStringOut(l.generateAndWrapFn, service, payload)
}

func (l *dlLibrary) openSecretFile(path string, wrapped []byte) (int32, int32) {
	return l.callStringOut(l.openSecretFileFn, path, wrapped)
}

func (l *dlLibrary) callStringOut(fn unsafe.Pointer, text string, out []byte) (int32, int32) {
	ctext := C.CString(text)
	defer C.free(unsafe.Pointer(ctext))

	outLen := C.int(len(out))
	status := C.hg_call_string_out(fn, ctext, bytePointer(out), &outLen)
	runtime.KeepAlive(out)
	return int32(status), int32(outLen)
}

func (l *dlLibrary) releaseWrappedKey(service string, payload []byte) int32 {
	cservice := C.CString(service)
	defer C.free(unsafe.Pointer(cservice))

	status := C.hg_call_release(l.releaseFn, cservice, bytePointer(payload), C.int(len(payload)))
	runtime.KeepAlive(payload)
	return int32(status)
}

func (l *dlLibrary) unwrapSecret(service, secretName string, wrapped, secret []byte) (int32, int32) {
	cservice := C.CString(service)
	defer C.free(unsafe.Pointer(cservice))
	cname := C.CString(secretName)
	defer C.free(unsafe.Pointer(cname))

	outLen := C.int(len(secret))
	status := C.hg_call_unwrap_secret(l.unwrapSecretFn, cservice, cname, bytePointer(wrapped), C.int(len(wrapped)),
		bytePointer(secret), &outLen)
	runtime.KeepAlive(wrapped)
	runtime.KeepAlive(secret)
	return int32(status), int32(outLen)
}

func (l *dlLibrary) describeStatus(status int32) string { return l.describe(status) }

// hardenProcess is hkdfguard_harden_process_with_flags(unsigned int flags).
func (l *dlLibrary) hardenProcess(flags uint32) int32 {
	return int32(C.hg_call_harden(l.hardenFn, C.uint(flags)))
}

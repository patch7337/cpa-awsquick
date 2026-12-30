//go:build !windows

package tests

/*
#cgo linux LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef int (*cpa_init_fn)(void*, void*);
typedef int (*cpa_call_fn)(char*, uint8_t*, size_t, void*);
typedef void (*cpa_free_fn)(void*, size_t);
typedef void (*cpa_shutdown_fn)(void);

static int invoke_cpa_init(void* fn, void* host_api, void* plugin_api) {
	return ((cpa_init_fn)fn)(host_api, plugin_api);
}

static int invoke_cpa_call(void* fn, char* method, uint8_t* req, size_t req_len, void* resp) {
	return ((cpa_call_fn)fn)(method, req, req_len, resp);
}

static void invoke_cpa_free(void* fn, void* ptr, size_t len) {
	((cpa_free_fn)fn)(ptr, len);
}

static void invoke_cpa_shutdown(void* fn) {
	((cpa_shutdown_fn)fn)();
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

func platformSharedLibExt() string {
	if runtime.GOOS == "darwin" {
		return ".dylib"
	}
	return ".so"
}

var sharedLibExt = platformSharedLibExt()

type nativePluginLib struct {
	handle  unsafe.Pointer
	initSym unsafe.Pointer
	callSym unsafe.Pointer
	freeSym unsafe.Pointer
	shutSym unsafe.Pointer
}

func openNativePlugin(path string) (*nativePluginLib, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	handle := C.dlopen(cPath, C.RTLD_NOW|C.RTLD_LOCAL)
	if handle == nil {
		return nil, fmt.Errorf("dlopen(%s) failed: %s", path, C.GoString(C.dlerror()))
	}
	lookup := func(sym string) (unsafe.Pointer, error) {
		cSym := C.CString(sym)
		defer C.free(unsafe.Pointer(cSym))
		ptr := C.dlsym(handle, cSym)
		if ptr == nil {
			return nil, fmt.Errorf("dlsym(%s) failed: %s", sym, C.GoString(C.dlerror()))
		}
		return ptr, nil
	}
	initSym, err := lookup("cliproxy_plugin_init")
	if err != nil {
		return nil, err
	}
	callSym, err := lookup("cliproxyPluginCall")
	if err != nil {
		return nil, err
	}
	freeSym, err := lookup("cliproxyPluginFree")
	if err != nil {
		return nil, err
	}
	shutSym, err := lookup("cliproxyPluginShutdown")
	if err != nil {
		return nil, err
	}
	return &nativePluginLib{
		handle:  handle,
		initSym: initSym,
		callSym: callSym,
		freeSym: freeSym,
		shutSym: shutSym,
	}, nil
}

func (n *nativePluginLib) init(hostAPI, pluginAPI unsafe.Pointer) int {
	return int(C.invoke_cpa_init(n.initSym, hostAPI, pluginAPI))
}

func (n *nativePluginLib) call(method *byte, reqPtr unsafe.Pointer, reqLen uintptr, resp unsafe.Pointer) int {
	return int(C.invoke_cpa_call(n.callSym, (*C.char)(unsafe.Pointer(method)), (*C.uint8_t)(reqPtr), C.size_t(reqLen), resp))
}

func (n *nativePluginLib) free(ptr unsafe.Pointer, length uintptr) {
	if n != nil && n.freeSym != nil && ptr != nil {
		C.invoke_cpa_free(n.freeSym, ptr, C.size_t(length))
	}
}

func (n *nativePluginLib) shutdown() {
	if n != nil && n.shutSym != nil {
		C.invoke_cpa_shutdown(n.shutSym)
	}
}

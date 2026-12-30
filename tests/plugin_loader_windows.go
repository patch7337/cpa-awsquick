//go:build windows

package tests

import (
	"fmt"
	"syscall"
	"unsafe"
)

const sharedLibExt = ".dll"

type nativePluginLib struct {
	dll      *syscall.DLL
	initProc *syscall.Proc
	callProc *syscall.Proc
	freeProc *syscall.Proc
	shutProc *syscall.Proc
}

func openNativePlugin(path string) (*nativePluginLib, error) {
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("LoadDLL failed: %w", err)
	}
	initProc, err := dll.FindProc("cliproxy_plugin_init")
	if err != nil {
		dll.Release()
		return nil, fmt.Errorf("find cliproxy_plugin_init: %w", err)
	}
	callProc, err := dll.FindProc("cliproxyPluginCall")
	if err != nil {
		dll.Release()
		return nil, fmt.Errorf("find cliproxyPluginCall: %w", err)
	}
	freeProc, err := dll.FindProc("cliproxyPluginFree")
	if err != nil {
		dll.Release()
		return nil, fmt.Errorf("find cliproxyPluginFree: %w", err)
	}
	shutProc, err := dll.FindProc("cliproxyPluginShutdown")
	if err != nil {
		dll.Release()
		return nil, fmt.Errorf("find cliproxyPluginShutdown: %w", err)
	}
	return &nativePluginLib{
		dll:      dll,
		initProc: initProc,
		callProc: callProc,
		freeProc: freeProc,
		shutProc: shutProc,
	}, nil
}

func (n *nativePluginLib) init(hostAPI, pluginAPI unsafe.Pointer) int {
	rc, _, _ := n.initProc.Call(uintptr(hostAPI), uintptr(pluginAPI))
	return int(rc)
}

func (n *nativePluginLib) call(method *byte, reqPtr unsafe.Pointer, reqLen uintptr, resp unsafe.Pointer) int {
	rc, _, _ := n.callProc.Call(uintptr(unsafe.Pointer(method)), uintptr(reqPtr), reqLen, uintptr(resp))
	return int(rc)
}

func (n *nativePluginLib) free(ptr unsafe.Pointer, length uintptr) {
	if n != nil && n.freeProc != nil && ptr != nil {
		_, _, _ = n.freeProc.Call(uintptr(ptr), length)
	}
}

func (n *nativePluginLib) shutdown() {
	if n != nil && n.shutProc != nil {
		_, _, _ = n.shutProc.Call()
	}
}

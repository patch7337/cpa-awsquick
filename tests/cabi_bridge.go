package tests

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int goTestHostCall(void*, char*, uint8_t*, size_t, cliproxy_buffer*);
extern void goTestHostFree(void*, size_t);

static int c_test_host_call(void* host_ctx, const char* method, const uint8_t* req, size_t req_len, cliproxy_buffer* resp) {
	return goTestHostCall(host_ctx, (char*)method, (uint8_t*)req, req_len, resp);
}

static void c_test_host_free(void* ptr, size_t len) {
	goTestHostFree(ptr, len);
}

static cliproxy_host_api* alloc_host_api(void* host_ctx) {
	cliproxy_host_api* api = (cliproxy_host_api*)calloc(1, sizeof(cliproxy_host_api));
	if (api == NULL) {
		return NULL;
	}
	api->abi_version = 1;
	api->host_ctx = host_ctx;
	api->call = c_test_host_call;
	api->free_buffer = c_test_host_free;
	return api;
}

static cliproxy_plugin_api* alloc_plugin_api(void) {
	return (cliproxy_plugin_api*)calloc(1, sizeof(cliproxy_plugin_api));
}
*/
import "C"

import (
	"encoding/json"
	"sync"
	"time"
	"unsafe"
)

type streamCapture struct {
	chunks            []string
	closed            bool
	errMsg            string
	errObj            map[string]any
	usageMeasurements []map[string]any
	done              chan struct{}
}

type hostHarness struct {
	mu           sync.Mutex
	streams      map[string]*streamCapture
	logs         []map[string]any
	authFiles    map[string][]byte
	savedAuths   map[string][]byte
	contextDone  map[string]bool
	contextWait  map[string]chan struct{}
	callbackHits map[string]int
}

func newHostHarness() *hostHarness {
	return &hostHarness{
		streams:      make(map[string]*streamCapture),
		authFiles:    make(map[string][]byte),
		savedAuths:   make(map[string][]byte),
		contextDone:  make(map[string]bool),
		contextWait:  make(map[string]chan struct{}),
		callbackHits: make(map[string]int),
	}
}

func (h *hostHarness) markContextDone(id string) {
	h.mu.Lock()
	h.contextDone[id] = true
	if ch, ok := h.contextWait[id]; ok {
		close(ch)
		delete(h.contextWait, id)
	}
	h.mu.Unlock()
}

func (h *hostHarness) prepareStream(id string) *streamCapture {
	h.mu.Lock()
	defer h.mu.Unlock()
	sc := &streamCapture{done: make(chan struct{})}
	h.streams[id] = sc
	return sc
}

var (
	activeHarnessMu sync.Mutex
	activeHarness   *hostHarness
)

func setActiveHarness(h *hostHarness) {
	activeHarnessMu.Lock()
	activeHarness = h
	activeHarnessMu.Unlock()
}

func getActiveHarness() *hostHarness {
	activeHarnessMu.Lock()
	h := activeHarness
	activeHarnessMu.Unlock()
	return h
}

//export goTestHostCall
func goTestHostCall(_ unsafe.Pointer, methodPtr *C.char, reqPtr *C.uint8_t, reqLen C.size_t, resp *C.cliproxy_buffer) C.int {
	method := C.GoString(methodPtr)
	var reqBytes []byte
	if reqPtr != nil && reqLen > 0 {
		reqBytes = C.GoBytes(unsafe.Pointer(reqPtr), C.int(reqLen))
	}

	respBytes := []byte(`{"ok":true}`)
	if h := getActiveHarness(); h != nil {
		h.mu.Lock()
		h.callbackHits[method]++
		h.mu.Unlock()
		switch method {
		case "host.stream.emit":
			var req struct {
				StreamID          string           `json:"stream_id"`
				Payload           []byte           `json:"payload"`
				UsageMeasurements []map[string]any `json:"usage_measurements"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			if sc, ok := h.streams[req.StreamID]; ok {
				sc.chunks = append(sc.chunks, string(req.Payload))
				if len(req.UsageMeasurements) > 0 {
					sc.usageMeasurements = append(sc.usageMeasurements, req.UsageMeasurements...)
				}
			}
			h.mu.Unlock()

		case "host.stream.close":
			var req struct {
				StreamID          string           `json:"stream_id"`
				Error             string           `json:"error"`
				ErrorDetail       map[string]any   `json:"error_detail"`
				UsageMeasurements []map[string]any `json:"usage_measurements"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			if sc, ok := h.streams[req.StreamID]; ok && !sc.closed {
				sc.closed = true
				sc.errMsg = req.Error
				sc.errObj = req.ErrorDetail
				if len(req.UsageMeasurements) > 0 {
					sc.usageMeasurements = append(sc.usageMeasurements, req.UsageMeasurements...)
				}
				close(sc.done)
			}
			h.mu.Unlock()

		case "host.log":
			var entry map[string]any
			if json.Unmarshal(reqBytes, &entry) == nil {
				h.mu.Lock()
				h.logs = append(h.logs, entry)
				h.mu.Unlock()
			}

		case "host.auth.list":
			h.mu.Lock()
			files := make([]map[string]any, 0, len(h.authFiles))
			for name := range h.authFiles {
				files = append(files, map[string]any{"id": name, "auth_index": name, "name": name})
			}
			h.mu.Unlock()
			respBytes, _ = json.Marshal(map[string]any{"ok": true, "result": map[string]any{"files": files}})

		case "host.auth.get":
			var req struct {
				AuthIndex string `json:"auth_index"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			raw, ok := h.authFiles[req.AuthIndex]
			h.mu.Unlock()
			if !ok {
				respBytes = []byte(`{"ok":false,"error":{"code":"not_found","message":"auth not found","http_status":404}}`)
			} else {
				respBytes, _ = json.Marshal(map[string]any{
					"ok": true,
					"result": map[string]any{
						"auth_index": req.AuthIndex,
						"name":       req.AuthIndex,
						"json":       json.RawMessage(raw),
					},
				})
			}

		case "host.auth.save":
			var req struct {
				Name string          `json:"name"`
				JSON json.RawMessage `json:"json"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			cp := append([]byte(nil), req.JSON...)
			h.savedAuths[req.Name] = cp
			h.authFiles[req.Name] = cp
			h.mu.Unlock()

		case "host.context.done":
			var req struct {
				HostCallbackID string `json:"host_callback_id"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			done := h.contextDone[req.HostCallbackID]
			h.mu.Unlock()
			reason := ""
			if done {
				reason = "canceled"
			}
			respBytes, _ = json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"done":   done,
					"reason": reason,
				},
			})

		case "host.context.wait":
			var req struct {
				HostCallbackID string `json:"host_callback_id"`
				TimeoutMS      int64  `json:"timeout_ms"`
			}
			_ = json.Unmarshal(reqBytes, &req)
			h.mu.Lock()
			done := h.contextDone[req.HostCallbackID]
			var waitCh chan struct{}
			if !done {
				waitCh = h.contextWait[req.HostCallbackID]
				if waitCh == nil {
					waitCh = make(chan struct{})
					h.contextWait[req.HostCallbackID] = waitCh
				}
			}
			h.mu.Unlock()
			if done {
				respBytes, _ = json.Marshal(map[string]any{
					"ok":     true,
					"result": map[string]any{"done": true, "reason": "canceled"},
				})
				break
			}
			waitDur := 150 * time.Millisecond
			if req.TimeoutMS > 0 && time.Duration(req.TimeoutMS)*time.Millisecond < waitDur {
				waitDur = time.Duration(req.TimeoutMS) * time.Millisecond
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-waitCh:
				timer.Stop()
				respBytes, _ = json.Marshal(map[string]any{
					"ok":     true,
					"result": map[string]any{"done": true, "reason": "canceled"},
				})
			case <-timer.C:
				respBytes, _ = json.Marshal(map[string]any{
					"ok":     true,
					"result": map[string]any{"done": false, "timed_out": true},
				})
			}
		}
	}

	if resp != nil {
		resp.ptr = C.CBytes(respBytes)
		resp.len = C.size_t(len(respBytes))
	}
	return 0
}

//export goTestHostFree
func goTestHostFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

type cabiHostAPI = C.cliproxy_host_api
type cabiPluginAPI = C.cliproxy_plugin_api
type cabiBuffer = C.cliproxy_buffer

func newCABIHostAPI() *cabiHostAPI {
	return C.alloc_host_api(nil)
}

func newCABIPluginAPI() *cabiPluginAPI {
	return C.alloc_plugin_api()
}

func allocCBytes(data []byte) unsafe.Pointer {
	if len(data) == 0 {
		return nil
	}
	return C.CBytes(data)
}

func allocCABIBuffer() *cabiBuffer {
	return (*cabiBuffer)(C.calloc(1, C.sizeof_cliproxy_buffer))
}

func freeCABIPtr(p unsafe.Pointer) {
	if p != nil {
		C.free(p)
	}
}

func copyCABIBuffer(buf cabiBuffer) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	return C.GoBytes(buf.ptr, C.int(buf.len))
}

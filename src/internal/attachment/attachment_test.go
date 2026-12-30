package attachment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestThreeStepUploadAndDLPPolling(t *testing.T) {
	var pollCount atomic.Int32
	var gotPutCT string
	var gotPutAuth string
	var gotPutBody string
	var gotStatusBodyType string

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/qbs-event":
			var req struct {
				EventBody struct {
					InvokeAgent struct {
						Path        string            `json:"path"`
						QueryParams map[string]string `json:"queryParams"`
						Body        json.RawMessage   `json:"body"`
					} `json:"invokeAgent"`
				} `json:"eventBody"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			switch req.EventBody.InvokeAgent.Path {
			case "attachments":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"api_response": map[string]any{
								"statusCode": 200,
								"body": map[string]any{
									"attachmentId": "att-123",
									"uploadUrl":    srv.URL + "/s3/att-123",
								},
							},
						},
					},
				})
			case "attachments/status":
				// Assert body is a JSON object (starts with '{'), never a quoted JSON string.
				trimmed := strings.TrimSpace(string(req.EventBody.InvokeAgent.Body))
				if strings.HasPrefix(trimmed, "{") {
					gotStatusBodyType = "object"
				} else {
					gotStatusBodyType = "non-object:" + trimmed
				}
				n := pollCount.Add(1)
				status := "SCANNING"
				if n >= 2 {
					status = "READY"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"api_response": map[string]any{
								"statusCode": 200,
								"body":       map[string]any{"attachmentId": "att-123", "status": status},
							},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		case "/s3/att-123":
			if r.Method != http.MethodPut {
				http.Error(w, "want PUT", http.StatusMethodNotAllowed)
				return
			}
			gotPutCT = r.Header.Get("Content-Type")
			gotPutAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			gotPutBody = string(b)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{
		PollInterval:    10 * time.Millisecond,
		MaxPollAttempts: 5,
	}

	ref, err := uploader.Upload(context.Background(), cfg, srv.URL, "bearer-tok", "", "shot.png", "image/png", []byte("PNGDATA"))
	if err != nil {
		t.Fatalf("Upload failed: %v", err)
	}
	if ref.AttachmentID != "att-123" || ref.ContentType != "image/png" || ref.SizeBytes != 7 {
		t.Fatalf("unexpected ref: %+v", ref)
	}
	if gotPutCT != "application/octet-stream" {
		t.Fatalf("S3 PUT must use application/octet-stream, got %q", gotPutCT)
	}
	if gotPutAuth != "" {
		t.Fatalf("S3 PUT must not send Authorization header, got %q", gotPutAuth)
	}
	if gotPutBody != "PNGDATA" {
		t.Fatalf("S3 PUT body mismatch: %q", gotPutBody)
	}
	if gotStatusBodyType != "object" {
		t.Fatalf("expected object body in qbs-event DLP poll, got %q", gotStatusBodyType)
	}
	if pollCount.Load() != 2 {
		t.Fatalf("expected 2 DLP polls before READY, got %d", pollCount.Load())
	}
}

func TestPlanAndOffloadFallbackModes(t *testing.T) {
	var uploadedFiles []string
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/qbs-event":
			var req struct {
				EventBody struct {
					InvokeAgent struct {
						Path string         `json:"path"`
						Body map[string]any `json:"body"`
					} `json:"invokeAgent"`
				} `json:"eventBody"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			if req.EventBody.InvokeAgent.Path == "attachments" {
				fn, _ := req.EventBody.InvokeAgent.Body["filename"].(string)
				uploadedFiles = append(uploadedFiles, fn)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"attachmentId": "att-ctx-" + fn,
					"uploadUrl":    srv.URL + "/s3/" + fn,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "CLEAN"})
		default:
			if strings.HasPrefix(r.URL.Path, "/s3/") {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}

	// Case 1: Large history offloaded into context_part_1.txt, keeping System + FinalTurn + ToolXML inline.
	bigHistory := strings.Repeat("History item detail. ", 250)
	res, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     "SYSTEM_PINNED",
		HistoryBlocks:    []string{bigHistory},
		FinalUserTurn:    "FINAL_TURN_PINNED",
		ToolInterfaceXML: "<caller_tool_interface><tool name=\"read_file\"/></caller_tool_interface>",
		MaxFrameBytes:    2048,
		OverflowFallback: "trim",
	}, nil)
	if err != nil {
		t.Fatalf("offload failed: %v", err)
	}
	if !res.Offloaded || len(res.Attachments) != 1 || res.Attachments[0].Filename != "context_part_1.txt" {
		t.Fatalf("expected context_part_1.txt offload, got %+v", res)
	}
	if !strings.Contains(res.Parts[0], "FINAL_TURN_PINNED") || !strings.Contains(res.Parts[0], "<caller_tool_interface>") {
		t.Fatalf("expected final turn & tools preserved inline, got %q", res.Parts[0])
	}

	// Case 2: Un-offloadable huge final turn under each fallback mode ("error", "trim", "chunk").
	hugeFinal := strings.Repeat("HelloQuickWorld ", 300)
	_, errModeErr := PlanAndOffload(context.Background(), cfg, nil, "", "", "", PlanInput{
		FinalUserTurn:    hugeFinal,
		ToolInterfaceXML: "<caller_tool_interface/>",
		MaxFrameBytes:    1200,
		OverflowFallback: "error",
	}, nil)
	var abiErr *abi.Error
	if !errors.As(errModeErr, &abiErr) || abiErr.Code != abi.ErrorCodeRequestScoped {
		t.Fatalf("expected ErrorCodeRequestScoped for error fallback, got %v", errModeErr)
	}

	trimRes, errTrim := PlanAndOffload(context.Background(), cfg, nil, "", "", "", PlanInput{
		FinalUserTurn:    hugeFinal,
		ToolInterfaceXML: "<caller_tool_interface/>",
		MaxFrameBytes:    1200,
		OverflowFallback: "trim",
	}, nil)
	if errTrim != nil || !trimRes.Trimmed || len(trimRes.Parts) != 1 {
		t.Fatalf("expected trimmed 1 part, got %+v err=%v", trimRes, errTrim)
	}
	if !strings.Contains(trimRes.Parts[0], "<caller_tool_interface/>") {
		t.Fatalf("trim dropped tool interface XML")
	}

	// Case 2b: Trim preserves 70% priority for FinalUserTurn over bulky SystemPrompt.
	trimSysRes, errTrimSys := PlanAndOffload(context.Background(), cfg, nil, "", "", "", PlanInput{
		SystemPrompt:     strings.Repeat("SYS_GUIDELINE ", 150),
		FinalUserTurn:    "IMPORTANT_USER_TASK_TOKEN",
		ToolInterfaceXML: "<caller_tool_interface/>",
		MaxFrameBytes:    1400,
		OverflowFallback: "trim",
	}, nil)
	if errTrimSys != nil || !strings.Contains(trimSysRes.Parts[0], "IMPORTANT_USER_TASK_TOKEN") || !strings.Contains(trimSysRes.Parts[0], "<caller_instructions>") {
		t.Fatalf("expected wrapped caller_instructions and full FinalUserTurn preserved, got err=%v part=%q", errTrimSys, trimSysRes.Parts[0])
	}

	est := defaultFrameEstimator(256)
	chunkRes, errChunk := PlanAndOffload(context.Background(), cfg, nil, "", "", "", PlanInput{
		FinalUserTurn:    hugeFinal,
		ToolInterfaceXML: "<caller_tool_interface/>",
		MaxFrameBytes:    1400,
		OverflowFallback: "chunk",
	}, est)
	if errChunk != nil || !chunkRes.Chunked || len(chunkRes.Parts) < 2 {
		t.Fatalf("expected >=2 chunks, got %+v err=%v", chunkRes, errChunk)
	}
	for i, p := range chunkRes.Parts {
		if got := est(p, nil); got > 1400 {
			t.Fatalf("chunk %d size %d exceeds max 1400", i, got)
		}
	}
	if !strings.Contains(chunkRes.Parts[len(chunkRes.Parts)-1], "<caller_tool_interface/>") {
		t.Fatalf("expected tool XML on final chunk")
	}
}

func TestDataPlaneUploadAndStringifiedQBSUnwrap(t *testing.T) {
	var dlpPolls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			if ct := r.Header.Get("Content-Type"); ct != "application/octet-stream" {
				t.Fatalf("want octet-stream on upload-attachment, got %q", ct)
			}
			if r.URL.Query().Get("name") != "shot.png" || r.URL.Query().Get("contentType") != "image/png" {
				t.Fatalf("unexpected query params: %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "dp-att-1"})
		case "/integration/quick-work/attachment-dlp-status":
			n := dlpPolls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "SCANNING"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		case "/integration/quick-work/qbs-event":
			inner, _ := json.Marshal(map[string]any{
				"type":   "api_response",
				"status": 201,
				"body":   `{"name":"shot.png","path":"/data/s3files/users/u1/sessions/thread-1/workspace/attached_files/shot.png","size":7}`,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"invokeAgentResponse": string(inner),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 5}
	ref, err := uploader.Upload(context.Background(), cfg, srv.URL, "acc-tok", "", "shot.png", "image/png", []byte("PNGDATA"))
	if err != nil {
		t.Fatalf("DataPlane Upload err: %v", err)
	}
	if ref.AttachmentID != "dp-att-1" || ref.Type != "image" || ref.ContentSha256 == "" {
		t.Fatalf("unexpected DataPlane ref: %+v", ref)
	}
	if dlpPolls.Load() != 2 {
		t.Fatalf("expected 2 DLP polls, got %d", dlpPolls.Load())
	}

	delivered, err := uploader.DeliverToThread(context.Background(), cfg, srv.URL, "acc-tok", "", "thread-1", ref)
	if err != nil {
		t.Fatalf("DeliverToThread err: %v", err)
	}
	if !delivered.BoundOutOfBand || !strings.Contains(delivered.Path, "/attached_files/shot.png") {
		t.Fatalf("expected boundOutOfBand + server path, got %+v", delivered)
	}

	// Verify UnwrapQBSEventResponse handles stringified invokeAgentResponse.
	inner, _ := json.Marshal(map[string]any{
		"type":   "api_response",
		"status": 200,
		"body":   `{"hello":"world"}`,
	})
	wrapped, _ := json.Marshal(map[string]any{
		"eventResponse": map[string]any{
			"invokeAgentResponse": string(inner),
		},
	})
	bodyMap, status, err := quickapi.UnwrapQBSEventResponse(wrapped)
	if err != nil || status != 200 || bodyMap["hello"] != "world" {
		t.Fatalf("stringified invokeAgentResponse unwrap failed: status=%d map=%+v err=%v", status, bodyMap, err)
	}
}

func TestDLPSkippedAndAllowAndFilesArrayPath(t *testing.T) {
	var dlpMode atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-dlp-1"})
		case "/integration/quick-work/attachment-dlp-status":
			switch dlpMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "SKIPPED", "policyAction": "ALLOW"})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "", "policyAction": "ALLOW"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "SKIPPED", "policyAction": "BLOCK"})
			}
		case "/integration/quick-work/qbs-event":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"invokeAgentResponse": map[string]any{
						"api_response": map[string]any{
							"statusCode": 200,
							"body": map[string]any{
								"files": []any{
									map[string]any{"path": "/workspace/attached_files/from_array.txt"},
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}

	ref, err := uploader.Upload(context.Background(), cfg, srv.URL, "acc", "", "a.txt", "text/plain", []byte("hi"))
	if err != nil {
		t.Fatalf("expected SKIPPED+ALLOW to succeed, got %v", err)
	}
	delivered, err := uploader.DeliverToThread(context.Background(), cfg, srv.URL, "acc", "", "th-1", ref)
	if err != nil || !delivered.BoundOutOfBand || delivered.Path != "/workspace/attached_files/from_array.txt" {
		t.Fatalf("expected files[0].path extraction, got ref=%+v err=%v", delivered, err)
	}

	dlpMode.Store(1)
	if _, err := uploader.Upload(context.Background(), cfg, srv.URL, "acc", "", "b.txt", "text/plain", []byte("hi")); err != nil {
		t.Fatalf("expected empty status + ALLOW to succeed, got %v", err)
	}

	dlpMode.Store(2)
	if _, err := uploader.Upload(context.Background(), cfg, srv.URL, "acc", "", "c.txt", "text/plain", []byte("hi")); err == nil {
		t.Fatal("expected policyAction=BLOCK to fail even when dlpJobStatus=SKIPPED")
	}
}

func TestDLPWarnCompletedPolicyAndBase64UnwrapAndProgressiveTrim(t *testing.T) {
	// 1. WARN policyAction and COMPLETED + REVIEW policyAction must fail closed.
	if done, err := evaluateDLPStatus(map[string]any{"policyAction": "WARN"}); !done || err == nil {
		t.Fatal("expected policyAction=WARN to fail closed")
	}
	if done, err := evaluateDLPStatus(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "REVIEW"}); !done || err == nil {
		t.Fatal("expected COMPLETED + non-ALLOW policyAction to fail closed")
	}
	if done, err := evaluateDLPStatus(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"}); !done || err != nil {
		t.Fatalf("expected COMPLETED + ALLOW to succeed, got done=%v err=%v", done, err)
	}

	// 2. UnwrapAPIResponseMap decodes body_encoding=base64.
	b64Body := `eyJhY2NvdW50IjoiZGVtbzEiLCJzdGF0dXMiOiJPSyJ9` // {"account":"demo1","status":"OK"}
	decoded, st, err := quickapi.UnwrapAPIResponseMap(map[string]any{
		"statusCode":    200,
		"body_encoding": "base64",
		"body":          b64Body,
	}, 200)
	if err != nil || st != 200 || decoded["account"] != "demo1" {
		t.Fatalf("base64 unwrap failed: st=%d decoded=%+v err=%v", st, decoded, err)
	}

	// 3. Progressive trimming shortens bulky old tool_result before dropping recent history turns.
	bigResult := "<caller_tool_call><tool_name>read</tool_name><arguments>{\"p\":\"x\"}</arguments></caller_tool_call>\n<caller_tool_result tool_use_id=\"t1\" is_error=\"false\">\n" + strings.Repeat("DATA ", 1000) + "\n</caller_tool_result>"
	recentTurn := "### Turn 3 (assistant)\nRECENT_KEEP_MARKER"
	res, err := PlanAndOffload(context.Background(), config.Default(), nil, "", "", "", PlanInput{
		SystemPrompt:     "SYS_KEEP",
		HistoryBlocks:    []string{bigResult, recentTurn},
		FinalUserTurn:    "FINAL_USER_TASK",
		MaxFrameBytes:    3200,
		OverflowFallback: "trim",
	}, defaultFrameEstimator(128))
	if err != nil {
		t.Fatalf("progressive trim failed: %v", err)
	}
	if !strings.Contains(res.Parts[0], "RECENT_KEEP_MARKER") || !strings.Contains(res.Parts[0], "FINAL_USER_TASK") {
		t.Fatalf("expected progressive trim to preserve recent turn & final user turn:\n%s", res.Parts[0])
	}
}

func TestPlanAndOffloadLargeToolsAndSingleTurnAndUploadFallback(t *testing.T) {
	var failUploads atomic.Bool
	var uploadCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			if failUploads.Load() {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			n := uploadCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-large-" + r.URL.Query().Get("name") + "-" + string(rune('0'+n))})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}

	// 1. Huge tools + huge single-turn user prompt + large system prompt fit within 58KB limit
	// WITHOUT uploading system_instructions or tools_schema as attachments.
	hugeTools := "<declared_tools>" + strings.Repeat("<tool name=\"mcp_long_tool\"><description>"+strings.Repeat("d", 1000)+"</description></tool>", 70) + "</declared_tools>"
	hugeFinal := strings.Repeat("FINAL_INSTRUCTION_LINE ", 1200)
	hugeSys := strings.Repeat("SYSTEM_POLICY_LINE ", 700)
	res, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     hugeSys,
		HistoryBlocks:    []string{strings.Repeat("HIST ", 5000)},
		FinalUserTurn:    hugeFinal,
		ToolInterfaceXML: hugeTools,
		UploadTag:        "thread-abc",
		Compactor: funcCompactor{
			tier3: func() string { return strings.Repeat("<tool name=\"t\"/>", 1500) },
			ultraCompact: func() string {
				return "<caller_tool_interface mode=\"ultra_compact\">mcp_long_tool()</caller_tool_interface>"
			},
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "trim",
	}, nil)
	if err != nil {
		t.Fatalf("expected huge tools + single turn offload to succeed, got %v", err)
	}
	if !res.Offloaded || len(res.Parts) != 1 || len(res.Parts[0]) > 58000 {
		t.Fatalf("expected single part <= 58000 with Offloaded=true, got len=%d offloaded=%v", len(res.Parts[0]), res.Offloaded)
	}
	if len(res.Attachments) != 2 {
		t.Fatalf("expected exactly 2 attachments (history + final user turn only), got %d: %+v", len(res.Attachments), res.Attachments)
	}
	for _, att := range res.Attachments {
		if strings.HasPrefix(att.Filename, "system_instructions") || strings.HasPrefix(att.Filename, "tools_schema") {
			t.Fatalf("forbidden system/tools attachment upload detected: %s", att.Filename)
		}
		if !strings.HasPrefix(att.Filename, "context_part_") && !strings.HasPrefix(att.Filename, "user_prompt") {
			t.Fatalf("unexpected attachment filename: %s", att.Filename)
		}
	}
	if strings.Contains(res.Parts[0], "tools_schema") || strings.Contains(res.Parts[0], "system_instructions") {
		t.Fatalf("expected no tools_schema/system_instructions pointers in prompt:\n%s", res.Parts[0])
	}

	// 1b. Huge tools exceeding Tier3 still drop to UltraCompact inline without uploading tools_schema;
	// bulky SystemPrompt (>= 8 KiB) offloads to context_part_1, while tiny SystemPrompt stays inline (0 uploads).
	resUC, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     hugeSys,
		FinalUserTurn:    "short task",
		ToolInterfaceXML: hugeTools,
		UploadTag:        "thread-uc",
		Compactor: funcCompactor{
			tier3: func() string { return strings.Repeat("<tool name=\"t\"/>", 4000) },
			ultraCompact: func() string {
				return "<caller_tool_interface mode=\"ultra_compact\">mcp_long_tool()</caller_tool_interface>"
			},
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "trim",
	}, nil)
	if err != nil {
		t.Fatalf("expected UltraCompact fallback with bulky system offload to succeed, got %v", err)
	}
	if len(resUC.Attachments) != 1 || !strings.HasPrefix(resUC.Attachments[0].Filename, "context_part_1") || !strings.Contains(resUC.Parts[0], `mode="ultra_compact"`) {
		t.Fatalf("expected 1 context_part attachment for bulky system and inline ultra_compact tools, got atts=%+v part=%s", resUC.Attachments, resUC.Parts[0])
	}

	resUCSmallSys, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     "SHORT_SYS",
		FinalUserTurn:    "short task",
		ToolInterfaceXML: hugeTools,
		UploadTag:        "thread-uc-small",
		Compactor: funcCompactor{
			tier3: func() string { return strings.Repeat("<tool name=\"t\"/>", 4000) },
			ultraCompact: func() string {
				return "<caller_tool_interface mode=\"ultra_compact\">mcp_long_tool()</caller_tool_interface>"
			},
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "trim",
	}, nil)
	if err != nil {
		t.Fatalf("expected UltraCompact fallback with short sys to succeed, got %v", err)
	}
	if len(resUCSmallSys.Attachments) != 0 || !strings.Contains(resUCSmallSys.Parts[0], `mode="ultra_compact"`) {
		t.Fatalf("expected 0 attachments and inline ultra_compact tools for short sys, got atts=%+v part=%s", resUCSmallSys.Attachments, resUCSmallSys.Parts[0])
	}

	// 1c. AllowOffload=false (e.g. Gateway mode) skips uploads and preserves head+tail via middle trim.
	uploadsBefore := uploadCount.Load()
	headMarker := "HEAD_TASK_START_"
	tailMarker := "_TAIL_TASK_END"
	bigTask := headMarker + strings.Repeat("M", 2500) + tailMarker
	resGW, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     false,
		HistoryBlocks:    []string{strings.Repeat("OLD_HISTORY ", 200)},
		FinalUserTurn:    bigTask,
		MaxFrameBytes:    1400,
		OverflowFallback: "trim",
	}, defaultFrameEstimator(128))
	if err != nil {
		t.Fatalf("AllowOffload=false trim failed: %v", err)
	}
	if uploadCount.Load() != uploadsBefore || resGW.Offloaded || !resGW.Trimmed {
		t.Fatalf("expected 0 uploads and Trimmed=true when AllowOffload=false, got %+v uploadsDelta=%d", resGW, uploadCount.Load()-uploadsBefore)
	}
	if !strings.Contains(resGW.Parts[0], headMarker) || !strings.Contains(resGW.Parts[0], tailMarker) {
		t.Fatalf("expected middle trim to keep head and tail markers, got:\n%s", resGW.Parts[0])
	}

	// 2. Non-auth upload failure gracefully falls back in trim mode without returning error.
	failUploads.Store(true)
	res2, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		HistoryBlocks:    []string{strings.Repeat("A", 12000), strings.Repeat("B", 12000)},
		FinalUserTurn:    "What happened?",
		MaxFrameBytes:    8000,
		OverflowFallback: "trim",
	}, nil)
	if err != nil {
		t.Fatalf("expected graceful non-auth upload failure fallback, got %v", err)
	}
	if len(res2.Parts) != 1 || len(res2.Parts[0]) > 8000 {
		t.Fatalf("expected trimmed fallback <= 8000, got len=%d", len(res2.Parts))
	}
}

func TestDeliverToThreadErrorVsNotFound(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0: // 200 without path -> must error loudly
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"eventResponse":{"invokeAgentResponse":{"api_response":{"statusCode":201,"body":{"ok":true}}}}}`))
		case 1: // 200 invalid JSON -> must error cleanly
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`not-json`))
		case 2: // 404 -> gracefully returns unbound ref without error
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := NewUploader()
	inRef := AttachmentRef{AttachmentID: "att-check", Filename: "doc.pdf", ContentType: "application/pdf"}

	if _, err := uploader.DeliverToThread(context.Background(), cfg, srv.URL, "tok", "", "th-1", inRef); err == nil {
		t.Fatal("expected error when 2xx files/upload response omits server path")
	}
	mode.Store(1)
	if _, err := uploader.DeliverToThread(context.Background(), cfg, srv.URL, "tok", "", "th-1", inRef); err == nil {
		t.Fatal("expected error when 2xx files/upload response has invalid JSON")
	}
	mode.Store(2)
	got, err := uploader.DeliverToThread(context.Background(), cfg, srv.URL, "tok", "", "th-1", inRef)
	if err != nil || got.Path != "" {
		t.Fatalf("expected 404 to return nil error and unbound ref, got ref=%+v err=%v", got, err)
	}
}

type funcCompactor struct {
	tier2        func() string
	hybrid       func() string
	dynamic      func(maxToolBytes int) string
	tier3        func() string
	ultraCompact func() string
	bounded      func(maxToolBytes int) string
}

func (f funcCompactor) Tier2() string {
	if f.tier2 != nil {
		return f.tier2()
	}
	return ""
}

func (f funcCompactor) Hybrid() string {
	if f.hybrid != nil {
		return f.hybrid()
	}
	return ""
}

func (f funcCompactor) Dynamic(maxToolBytes int) string {
	if f.dynamic != nil {
		return f.dynamic(maxToolBytes)
	}
	return ""
}

func (f funcCompactor) Tier3() string {
	if f.tier3 != nil {
		return f.tier3()
	}
	return ""
}

func (f funcCompactor) UltraCompact() string {
	if f.ultraCompact != nil {
		return f.ultraCompact()
	}
	return ""
}

func (f funcCompactor) Bounded(maxToolBytes int) string {
	if f.bounded != nil {
		return f.bounded(maxToolBytes)
	}
	return ""
}

func TestV05BudgetTier2BeforeChunkBeforeTier3And24KBFinalTurnInline(t *testing.T) {
	var failUploads atomic.Bool
	var uploadNames []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			uploadNames = append(uploadNames, r.URL.Query().Get("name"))
			if failUploads.Load() {
				http.Error(w, "upload unavailable", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-ctx-v051"})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 2}
	est := defaultFrameEstimator(256)

	// 1. Attachment-first (v0.5.1): 16 KiB SystemPrompt offloads to context_part_1.txt so
	// 16 KiB FinalUserTurn (< 24 KiB) + Tier2 tools fit in ONE single turn (zero chunking, zero user_prompt.txt).
	resSingle, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     strings.Repeat("SYS_LINE\n", 1800),       // ~16 KB
		FinalUserTurn:    strings.Repeat("USER_CODE_LINE\n", 1050), // ~15.7 KB (< 24 KiB)
		ToolInterfaceXML: "<caller_tool_interface>" + strings.Repeat("TOOL_FULL ", 600) + "</caller_tool_interface>",
		Compactor: funcCompactor{
			tier2:        func() string { return "<caller_tool_interface>TIER2_TOOLS</caller_tool_interface>" },
			tier3:        func() string { return "<caller_tool_interface>TIER3_TOOLS</caller_tool_interface>" },
			ultraCompact: func() string { return "<caller_tool_interface>ULTRA</caller_tool_interface>" },
		},
		MaxFrameBytes:    24000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload attachment-first err: %v", err)
	}
	if !resSingle.Offloaded || resSingle.Chunked || len(resSingle.Parts) != 1 || len(resSingle.Attachments) != 1 {
		t.Fatalf("expected single-turn context offload (parts=1, atts=1), got %+v", resSingle)
	}
	if !strings.HasPrefix(resSingle.Attachments[0].Filename, "context_part_1") {
		t.Fatalf("expected context_part_1 attachment, never user_prompt.txt: got %q", resSingle.Attachments[0].Filename)
	}
	if !strings.Contains(resSingle.Parts[0], "USER_CODE_LINE") || resSingle.ToolsTier != "full" {
		t.Fatalf("expected 16KB FinalUserTurn inline and full tools preserved after system offload, got tier=%q", resSingle.ToolsTier)
	}

	// 2. When upload is unavailable, falls back cleanly to minimal 2-part chunking with Tier2 tools
	// (only attempting context upload once and never uploading user_prompt.txt for < 24 KiB FinalUserTurn).
	uploadNames = nil
	failUploads.Store(true)
	res16k, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:     true,
		SystemPrompt:     strings.Repeat("SYS_LINE\n", 1800),       // ~16 KB
		FinalUserTurn:    strings.Repeat("USER_CODE_LINE\n", 1050), // ~15.7 KB (< 24 KiB)
		ToolInterfaceXML: "<caller_tool_interface>" + strings.Repeat("TOOL_FULL ", 600) + "</caller_tool_interface>",
		Compactor: funcCompactor{
			tier2:        func() string { return "<caller_tool_interface>TIER2_TOOLS</caller_tool_interface>" },
			tier3:        func() string { return "<caller_tool_interface>TIER3_TOOLS</caller_tool_interface>" },
			ultraCompact: func() string { return "<caller_tool_interface>ULTRA</caller_tool_interface>" },
		},
		MaxFrameBytes:    24000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload fallback chunk err: %v", err)
	}
	if len(uploadNames) != 1 || !strings.HasPrefix(uploadNames[0], "context_part_1") {
		t.Fatalf("expected exactly 1 failed context_part attempt (no redundant retries or user_prompt upload), got %v", uploadNames)
	}
	if !res16k.Chunked || len(res16k.Parts) != 2 {
		t.Fatalf("expected minimal 2-part chunking with Tier2 tools, got parts=%d tier=%s", len(res16k.Parts), res16k.ToolsTier)
	}
	if res16k.ToolsTier != "tier2" {
		t.Fatalf("expected chunking to keep tier2 tools BEFORE degrading to tier3/ultra_compact, got %q", res16k.ToolsTier)
	}
	if res16k.SystemTrimmed {
		t.Fatalf("chunk fallback must never trim system prompt")
	}
	for i, part := range res16k.Parts {
		if sz := est(part, nil); sz > 24000 {
			t.Fatalf("part %d size %d exceeded max 24000", i, sz)
		}
	}

	// 3. Proactive SafeInlineFrameBytes offload: a 52KB dense inline prompt (P1 scenario: 26KB system + 26KB tools)
	// stays under 58KB maxBytes but exceeds SafeInlineFrameBytes=38000 -> proactively offloads system to context_part_1.txt!
	uploadNames = nil
	failUploads.Store(false)
	resProactive, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:         true,
		SystemPrompt:         strings.Repeat("CLAUDE_SYS_BLOCK ", 1600), // ~27 KB
		FinalUserTurn:        "create a pelican svg",
		ToolInterfaceXML:     "<caller_tool_interface>" + strings.Repeat("CORE_TOOL ", 2400) + "</caller_tool_interface>", // ~24 KB
		MaxFrameBytes:        58000,
		SafeInlineFrameBytes: 38000,
		OverflowFallback:     "chunk",
	}, est)
	if err != nil {
		t.Fatalf("proactive SafeInlineFrameBytes offload err: %v", err)
	}
	if !resProactive.Offloaded || len(resProactive.Parts) != 1 || len(resProactive.Attachments) != 1 {
		t.Fatalf("expected proactive single-turn context offload for 52KB dense prompt, got %+v", resProactive)
	}
	if sz := est(resProactive.Parts[0], resProactive.Attachments); sz > 38000 {
		t.Fatalf("expected inline part <= 38000 after proactive offload, got %d", sz)
	}
	if !strings.Contains(resProactive.Parts[0], "create a pelican svg") || !strings.Contains(resProactive.Parts[0], "<caller_tool_interface>") {
		t.Fatalf("expected final turn & tool interface preserved inline")
	}
}

func TestV056PreferInlineDirectChatCompactsToolsBeforeOffloadAndCapsExtremeMCP(t *testing.T) {
	var uploadCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			n := uploadCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": fmt.Sprintf("att-dc-%d", n)})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := &Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}
	est := func(text string, refs []AttachmentRef) int {
		return len(text) + len(refs)*180 + 400
	}

	// 1. P0-1: Dense 60KB toolset + small 2KB system/reminder with PreferInlineDirectChat=true
	// MUST compact tools to tier2_hybrid inline with ZERO attachment uploads!
	uploadCount.Store(0)
	resDirect, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:           true,
		PreferInlineDirectChat: true,
		SystemPrompt:           "Workspace rules: keep replies concise.",
		BackgroundBlocks:       []string{"<system-reminder>git branch: main</system-reminder>"},
		FinalUserTurn:          "Read main.go",
		ToolInterfaceXML:       "<caller_tool_interface>" + strings.Repeat("TOOL_FULL_SCHEMA ", 3600) + "</caller_tool_interface>", // ~61 KB
		Compactor: funcCompactor{
			tier2: func() string {
				return "<caller_tool_interface>" + strings.Repeat("TOOL_T2 ", 7500) + "</caller_tool_interface>"
			},
			hybrid: func() string {
				return "<caller_tool_interface>" + strings.Repeat("TOOL_HYB ", 2000) + "</caller_tool_interface>"
			}, // ~18 KB
			tier3:        func() string { return "<caller_tool_interface>TIER3</caller_tool_interface>" },
			ultraCompact: func() string { return "<caller_tool_interface>ULTRA</caller_tool_interface>" },
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload direct-chat err: %v", err)
	}
	if uploadCount.Load() != 0 || resDirect.Offloaded || len(resDirect.Attachments) != 0 {
		t.Fatalf("expected ZERO attachment uploads so direct_chat=true is preserved, got uploads=%d res=%+v", uploadCount.Load(), resDirect)
	}
	if resDirect.ToolsTier != "tier2_hybrid" || len(resDirect.Parts) != 1 {
		t.Fatalf("expected single-frame tier2_hybrid, got tier=%q parts=%d", resDirect.ToolsTier, len(resDirect.Parts))
	}

	// 2. Fidelity guard: huge 80KB history + modest 4KB full tools -> offload history and keep ToolsTier == "full"!
	uploadCount.Store(0)
	resHugeHist, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:           true,
		PreferInlineDirectChat: true,
		SystemPrompt:           "Workspace rules.",
		HistoryBlocks:          []string{strings.Repeat("HIST_TURN ", 8000)}, // ~80 KB
		FinalUserTurn:          "Continue refactor",
		ToolInterfaceXML:       "<caller_tool_interface>" + strings.Repeat("CORE_TOOL ", 400) + "</caller_tool_interface>", // ~4 KB
		Compactor: funcCompactor{
			tier2: func() string { return "<caller_tool_interface>T2</caller_tool_interface>" },
			tier3: func() string { return "<caller_tool_interface>T3</caller_tool_interface>" },
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload huge history err: %v", err)
	}
	if !resHugeHist.Offloaded || uploadCount.Load() != 1 || resHugeHist.ToolsTier != "full" {
		t.Fatalf("expected history offloaded while preserving full tool fidelity, got uploads=%d tier=%q offloaded=%v", uploadCount.Load(), resHugeHist.ToolsTier, resHugeHist.Offloaded)
	}

	// 3. P1-2: Extreme 500-MCP toolset where even UltraCompact > MaxFrameBytes uses Bounded -> single frame, 0 attachments!
	uploadCount.Store(0)
	resExtreme, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:           true,
		PreferInlineDirectChat: true,
		SystemPrompt:           "Workspace rules.",
		FinalUserTurn:          "List tools",
		ToolInterfaceXML:       "<caller_tool_interface>" + strings.Repeat("MCP_FULL ", 12000) + "</caller_tool_interface>",
		Compactor: funcCompactor{
			ultraCompact: func() string {
				return "<caller_tool_interface>" + strings.Repeat("MCP_UC ", 9500) + "</caller_tool_interface>"
			}, // ~66 KB > 58 KB
			bounded: func(maxBytes int) string {
				body := strings.Repeat("x", maxBytes-64)
				return "<caller_tool_interface>" + body + "</caller_tool_interface>"
			},
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload extreme MCP err: %v", err)
	}
	if uploadCount.Load() != 0 || len(resExtreme.Parts) != 1 || resExtreme.ToolsTier != "ultra_compact_bounded" {
		t.Fatalf("expected single-frame ultra_compact_bounded with 0 uploads, got uploads=%d parts=%d tier=%q", uploadCount.Load(), len(resExtreme.Parts), resExtreme.ToolsTier)
	}
	if sz := est(resExtreme.Parts[0], resExtreme.Attachments); sz > 58000 {
		t.Fatalf("bounded single frame exceeded 58000 bytes: got %d", sz)
	}
}

func TestV057Step0bNoLossyDropAndConcurrentUploadAuthErrorPriority(t *testing.T) {
	// 1. Step 0b must NOT invoke lossy CompactToolsBoundedFn when offloading bulky context
	// preserves 100% of declared tools without omitting any.
	var uploadCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			n := uploadCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": fmt.Sprintf("att-%d", n)})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "CLEAN"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	uploader := NewUploader()
	uploader.PollInterval = 5 * time.Millisecond
	est := func(text string, refs []AttachmentRef) int {
		return len(text) + len(refs)*180 + 256
	}

	boundedCalled := false
	res, err := PlanAndOffload(context.Background(), cfg, uploader, srv.URL, "tok", "", PlanInput{
		AllowOffload:           true,
		PreferInlineDirectChat: true,
		SystemPrompt:           strings.Repeat("System context rule line.\n", 750), // ~19.5 KB (< 22 KB guard, >= 8 KB bulky)
		FinalUserTurn:          "Inspect files",
		ToolInterfaceXML:       "<caller_tool_interface>" + strings.Repeat("TOOL_FULL ", 5200) + "</caller_tool_interface>", // ~52 KB
		Compactor: funcCompactor{
			ultraCompact: func() string {
				return "<caller_tool_interface>" + strings.Repeat("TOOL_UC ", 5000) + "</caller_tool_interface>"
			}, // ~40 KB (19.5+40 > 58KB, but fits after system offload!)
			bounded: func(maxBytes int) string {
				boundedCalled = true
				return "<caller_tool_interface>" + strings.Repeat("x", maxBytes-64) + "</caller_tool_interface>"
			},
		},
		MaxFrameBytes:    58000,
		OverflowFallback: "chunk",
	}, est)
	if err != nil {
		t.Fatalf("PlanAndOffload err: %v", err)
	}
	if boundedCalled || res.ToolsTier == "ultra_compact_bounded" {
		t.Fatalf("Step 0b invoked lossy tool-dropping bounded tier instead of offloading bulky system context: tier=%q", res.ToolsTier)
	}
	if !res.Offloaded || uploadCalls.Load() < 1 {
		t.Fatalf("expected bulky system context offloaded so all tools stay intact, got offloaded=%v uploads=%d", res.Offloaded, uploadCalls.Load())
	}

	// 2. uploadTextChunksConcurrent prioritizes 401 Unauthorized over context.Canceled from chunk 0.
	var authCalls atomic.Int32
	srv401 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := authCalls.Add(1)
		if n == 1 {
			// Slow down chunk 0 so chunk 1's 401 triggers cancelUploads() first.
			select {
			case <-r.Context().Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"expired token"}`))
	}))
	defer srv401.Close()

	_, _, errUp := uploadTextChunksConcurrent(
		context.Background(), cfg, uploader, srv401.URL, "tok", "",
		"context_part", "", strings.Repeat("A", 200), 100, 2,
	)
	if errUp == nil || !isAuthFailure(errUp) {
		t.Fatalf("expected 401 auth failure prioritized over context.Canceled, got %v", errUp)
	}
}

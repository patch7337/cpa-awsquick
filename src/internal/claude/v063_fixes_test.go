package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

func TestV063StripDietPreservesOSShellCWD(t *testing.T) {
	cfg := config.Default()
	cfg.SystemPromptDiet = "strip"
	parsed, err := ParseClaudeRequest([]byte(`{
		"model": "quick-balanced",
		"system": "You are Claude Code, a huge verbose IDE prompt.\n# Environment\n- Platform: win32\n- Default shell: powershell.exe\n- Primary working directory: D:\\Workspace\\demo\nLots of verbose manuals that should be stripped.",
		"tools": [{"name": "Bash", "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}}],
		"messages": [{"role": "user", "content": "List files"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest failed: %v", err)
	}
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	ts := &turnSession{
		exec:           exec,
		cfg:            cfg,
		parsed:         parsed,
		hasActiveTools: true,
		effectiveTools: parsed.Raw.Tools,
		fullToolsXML:   `<caller_tool_interface><tool name="Bash"/></caller_tool_interface>`,
	}
	compiled, err := ts.compileTurnPrompt(context.Background(), session.AcquirePlan{ThreadID: "th-strip-env"})
	if err != nil {
		t.Fatalf("compileTurnPrompt failed: %v", err)
	}
	body := strings.Join(compiled.Parts, "\n")
	if strings.Contains(body, "Lots of verbose manuals") {
		t.Fatalf("strip diet failed to drop verbose manuals:\n%s", body)
	}
	if !strings.Contains(body, "Platform: win32") || !strings.Contains(body, "Default shell: powershell.exe") || !strings.Contains(body, "Primary working directory: D:\\Workspace\\demo") {
		t.Fatalf("expected OS/Shell/CWD preserved under strip diet:\n%s", body)
	}
}

func TestV063Pseudo200ContentFilterAndBuiltInTransientRetry(t *testing.T) {
	// Verify classification rules: BUILT_IN and localized pseudo-200 content-filter retry,
	// while hard GUARDRAIL_BLOCKED and DLP policy do NOT trigger transient retry.
	if !isRetryableBuiltInContentFilterError("BUILT_IN", "Automated check failed") {
		t.Fatalf("expected BUILT_IN to be retryable")
	}
	if isRetryableBuiltInContentFilterError("GUARDRAIL_BLOCKED", "Blocked by safety guardrail") {
		t.Fatalf("hard GUARDRAIL_BLOCKED must not be marked retryable")
	}
	if isRetryableBuiltInContentFilterError("content_filtered", "Blocked by DLP policy") {
		t.Fatalf("DLP policy violation must not be marked retryable")
	}
	for _, sample := range []string{
		"That content did not pass our automated check. Please try again.",
		"The model's content filter stopped this reply.",
		"该内容未通过我们的自动检查。",
		"模型的内容过滤器已停止此回复。",
		"Nội dung này không vượt qua kiểm tra tự động của chúng tôi.",
	} {
		if !isPseudo200ContentFilterText(sample) {
			t.Fatalf("expected pseudo-200 content filter match for %q", sample)
		}
		if !mayStartPseudo200ContentFilterBoilerplate(sample[:minInt(len(sample), 12)]) {
			t.Fatalf("expected prefix match for %q", sample)
		}
	}

	// End-to-end 1-shot cold retry when attempt 1 returns localized ZH pseudo-200 content filter.
	var (
		mu       sync.Mutex
		attempts int
		upgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, err := eventstream.DecodeEnvelopePayload(raw)
			if err != nil || !ok {
				continue
			}
			var msg map[string]any
			if json.Unmarshal(inner, &msg) != nil {
				continue
			}
			switch msg["type"] {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				mu.Lock()
				attempts++
				cur := attempts
				mu.Unlock()
				if cur == 1 {
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "该内容未通过我们的自动检查。"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				} else {
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Recovered answer."})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.SessionReuse = false
	cfg.Incognito = false
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), models.NewProvider(config.NewStore(cfg)), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 40 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-filter-retry",
	})
	res, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "auth-v063-cf",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"Hello"}]}`),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(string(res.Payload), "Recovered answer.") {
		t.Fatalf("expected recovered answer on retry, got: %s", string(res.Payload))
	}
	mu.Lock()
	gotAttempts := attempts
	mu.Unlock()
	if gotAttempts != 2 {
		t.Fatalf("expected 2 attempts across pseudo-200 content-filter retry, got %d", gotAttempts)
	}
}

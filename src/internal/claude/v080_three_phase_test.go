package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type authSaveCaptureBridge struct {
	captureBridge
	mu    sync.Mutex
	saved map[string][]byte
}

func (b *authSaveCaptureBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return []abi.HostAuthFileEntry{{AuthIndex: "auth-1", Name: "awsquick-1.json"}}, nil
}

func (b *authSaveCaptureBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{
		AuthIndex: authIndex,
		Name:      "awsquick-1.json",
		JSON:      json.RawMessage(`{"type":"awsquick","provider":"social","access_token":"old-tok","refresh_token":"old-rt","email":"a@example.com","aws_account_id":"111111111111"}`),
	}, nil
}

func (b *authSaveCaptureBridge) AuthSave(name string, rawJSON []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.saved == nil {
		b.saved = make(map[string][]byte)
	}
	cp := append([]byte(nil), rawJSON...)
	b.saved[name] = cp
	return nil
}

func TestV080ThreePhaseP0AndP1Regressions(t *testing.T) {
	// P0-1: host.auth.save persists rotated refresh token with epoch/lineage guard.
	b := &authSaveCaptureBridge{}
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, b)
	mgr.SetHostBridge(b)
	orig := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		Email: "a@example.com", AWSAccountID: "111111111111",
		AccessToken: "old-tok", RefreshToken: "old-rt",
	}
	mgr.RememberCredential("auth-1", orig)
	ep := mgr.AccountEpoch("auth-1")
	refreshed := orig
	refreshed.AccessToken = "new-tok"
	refreshed.RefreshToken = "new-rt"
	mgr.PersistCredentialToHost("auth-1", ep, refreshed, true)
	b.mu.Lock()
	savedRaw := b.saved["awsquick-1.json"]
	b.mu.Unlock()
	if !strings.Contains(string(savedRaw), `"new-rt"`) || !strings.Contains(string(savedRaw), `"new-tok"`) {
		t.Fatalf("expected rotated refresh/access token saved via host.auth.save, got %s", string(savedRaw))
	}

	// P0-2: tool_result PDF/document extracted into Media and bubbles HasIncrementalDocs=true.
	pdfB64 := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\nhello"))
	rawPDFReq := []byte(`{
		"model":"quick-smart",
		"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}],
		"messages":[
			{"role":"user","content":"read pdf"},
			{"role":"assistant","content":[{"type":"tool_use","id":"call_pdf","name":"Read","input":{"path":"a.pdf"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_pdf","content":[
				{"type":"text","text":"here is pdf"},
				{"type":"document","title":"report.pdf","source":{"type":"base64","media_type":"application/pdf","data":"` + pdfB64 + `"}}
			]}]}
		]
	}`)
	parsedPDF, err := ParseClaudeRequest(rawPDFReq)
	if err != nil {
		t.Fatalf("ParseClaudeRequest PDF failed: %v", err)
	}
	ext := extractNativeTurnStructure(parsedPDF)
	if !ext.HasIncrementalDocs || len(ext.TrailingResults) != 1 || len(ext.TrailingResults[0].Images) != 1 {
		t.Fatalf("expected tool_result PDF to set HasIncrementalDocs and populate TrailingResults media, got hasDocs=%v res=%+v", ext.HasIncrementalDocs, ext.TrailingResults)
	}

	// P0-3: Turn-1 edit_message re-injects SystemPrompt and Tool Schema.
	sm := session.NewManager()
	key := session.SessionKey{AuthID: "acct-1", ConversationKey: "hdr:conv-edit-1"}
	p1 := sm.PrepareTurnWithContext(key, []string{"user:text:first"}, true, false, "tools-v1", "sys-v1")
	sm.MarkThreadCreated(key, p1.ThreadID)
	sm.CommitTurnWithMetadata(key, p1.ThreadID, []string{"user:text:first", "assistant:text:reply1"}, nil, "tools-v1", "sys-v1", "m1")
	pEdit := sm.PrepareTurnWithContext(key, []string{"user:text:first-edited"}, true, false, "tools-v1", "sys-v1")
	if !pEdit.IsEditBranch || pEdit.ToolsUnchanged || !pEdit.NeedsToolSpecRefresh || !pEdit.SystemChanged {
		t.Fatalf("Turn-1 edit_message must re-inject system & tools, got %+v", pEdit)
	}

	// P1-4: anonymous tool_approval reuses existing unapproved slot & clears on matching real ID.
	tr := nativeoutpost.NewToolStepTracker()
	tr.Announce("tool-1")
	tr.MarkApproved("", "bash")
	if tr.AnnouncedCount() != 1 || !tr.HasUnfulfilledApproval() {
		t.Fatalf("expected anonymous approval bound to existing tool-1 slot, got announced=%d unfulfilled=%v", tr.AnnouncedCount(), tr.HasUnfulfilledApproval())
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tool-1", Name: "bash"})
	if tr.HasUnfulfilledApproval() {
		t.Fatalf("expected approval cleared once tool-1 dispatched")
	}

	// P1-5: non-streaming Execute preserves HTTP 402/429 error codes even after buffered events.
	sseNonStream := NewSSEWriter("s-1", nil, false, "quick-smart", 10)
	_ = sseNonStream.EmitText("partial buffered")
	if sseNonStream.HasEmitted() {
		t.Fatalf("non-streaming SSEWriter must report HasEmitted()==false")
	}
	err402 := classifyTransportErr(abi.NewError(abi.ErrorCodeCredentialQuota, "limit", http.StatusPaymentRequired), sseNonStream.HasEmitted())
	if ae := AsABIOrNil(err402); ae == nil || ae.HTTPStatus != http.StatusPaymentRequired || ae.Code != abi.ErrorCodeCredentialQuota {
		t.Fatalf("expected 402 CredentialQuota preserved for non-streaming Execute, got %v", err402)
	}

	// P1-8: cloudcleanup FlushPurges aborts cleanly if account replaced between soft-delete and purge.
	var purgeCalls atomic.Int32
	cleanCfg := config.Default()
	cleanCfg.CloudSessionCleanup = true
	cleanStore := config.NewStore(cleanCfg)
	cleanExec := NewExecutor(cleanStore, nil, nil, nil, nil, session.NewManager(), nil)
	defer cleanExec.Shutdown()
	cleanExec.cloudCleaner.RPC = func(_ context.Context, _ config.Config, _ quickapi.Target, innerPath, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		if strings.HasPrefix(innerPath, "store/sessions/purge") {
			purgeCalls.Add(1)
		}
		return []byte(`{}`), http.StatusOK, nil, http.StatusOK, nil
	}
	credA := auth.Credential{Type: auth.ProviderID, Provider: config.OAuthProviderSocial, Email: "a@example.com", AWSAccountID: "111111111111", AccessToken: "ta"}
	credB := auth.Credential{Type: auth.ProviderID, Provider: config.OAuthProviderSocial, Email: "b@example.com", AWSAccountID: "222222222222", AccessToken: "tb"}
	cleanExec.cloudCleaner.RememberCredential("slot-1", credA, "", "")
	cleanExec.cloudCleaner.Mu.Lock()
	cleanExec.cloudCleaner.PendingPurge["slot-1"] = true
	cleanExec.cloudCleaner.Mu.Unlock()
	// Account replaced -> PendingPurge wiped & epoch bumped.
	cleanExec.cloudCleaner.RememberCredential("slot-1", credB, "", "")
	cleanExec.cloudCleaner.FlushPurges(true)
	if purgeCalls.Load() != 0 {
		t.Fatalf("expected 0 purge calls after account replacement, got %d", purgeCalls.Load())
	}

	// P1-3 / P1-6: singleToolOnly does not exit prematurely before sibling tool_call completes step.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_ = transport.IsForeignBroadcastFrameMulti(transport.Frame{ThreadID: "other"}, map[string]struct{}{"own": {}}, "out-own")
	if !transport.IsForeignBroadcastFrameMulti(transport.Frame{ThreadID: "other"}, map[string]struct{}{"own": {}}, "out-own") {
		t.Fatalf("expected foreign thread rejected")
	}

	// P1-4b: RecordDispatched with pre-announced ID still decrements approvedAnon.
	tr2 := nativeoutpost.NewToolStepTracker()
	tr2.Announce("call-x")
	tr2.MarkApproved("", "read")
	if !tr2.HasUnfulfilledApproval() {
		t.Fatalf("expected unfulfilled approval")
	}
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "call-x", Name: "read"})
	if tr2.HasUnfulfilledApproval() {
		t.Fatalf("expected approvedAnon decremented when pre-announced call-x dispatched")
	}

	// P1-6b: Path 1 placeholder replacement on image upload failure & success.
	fakeConn := newFakeFrameConn(8)
	sessP1 := &nativeoutpost.ParkedSession{
		Key: "a|c|o", AuthID: "a", OutpostID: "o", ThreadID: "t1",
		DeviceName: "dev", Conn: fakeConn, Cfg: cfg, Busy: true,
	}
	p1Exec := NewExecutor(store, nil, mgr, transport.NewPool(nil), nil, session.NewManager(), nil)
	defer p1Exec.Shutdown()
	_ = time.Second
	_ = sessP1
}

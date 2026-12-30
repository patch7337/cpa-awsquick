package transport

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV074ChunkAssemblerHasPendingChunksAndGatewayHeaders(t *testing.T) {
	asm := NewChunkAssembler()
	if asm.HasPendingChunks() {
		t.Fatalf("new assembler should have no pending chunks")
	}
	f1 := Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"c1","chunk_index":0,"total_chunks":2,"data":"{\"type\":\"text_delta\","}`),
	}
	_, handled, completed, err := asm.Feed(f1)
	if !handled || completed || err != nil {
		t.Fatalf("unexpected chunk 0 result: handled=%v completed=%v err=%v", handled, completed, err)
	}
	if !asm.HasPendingChunks() {
		t.Fatalf("expected HasPendingChunks=true while chunk 1 is still missing")
	}

	f2 := Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"c1","chunk_index":1,"total_chunks":2,"data":"\"payload\":{\"delta\":\"ok\"}}"}`),
	}
	out, handled, completed, err := asm.Feed(f2)
	if !handled || !completed || err != nil || out.Type != "text_delta" {
		t.Fatalf("unexpected chunk 1 result: out=%+v handled=%v completed=%v err=%v", out, handled, completed, err)
	}
	if asm.HasPendingChunks() {
		t.Fatalf("expected HasPendingChunks=false after final chunk assembled")
	}

	cfg := config.Default()
	cfg.BuildStage = "beta"
	uGW, hGW, isCBOR, err := BuildWSConnection(AuthSnapshot{
		Provider: "gateway",
		WSHost:   "gw.example.dev",
		IDToken:  "jwt-gw",
	}, cfg, "ws-1")
	if err != nil || !isCBOR || uGW == "" {
		t.Fatalf("BuildWSConnection gateway failed: %v", err)
	}
	if hGW.Get("X-Channel") != "beta" {
		t.Fatalf("expected X-Channel=beta on gateway WS headers, got %q", hGW.Get("X-Channel"))
	}

	uSoc, _, _, err := BuildWSConnection(AuthSnapshot{
		Provider: "social",
		WSHost:   "aidp.example.dev",
		IDToken:  "jwt-soc",
	}, cfg, "ws-2")
	if err != nil || !strings.Contains(uSoc, "channel=beta") {
		t.Fatalf("expected social WS URL to propagate build_stage channel=beta, got %q err=%v", uSoc, err)
	}
}

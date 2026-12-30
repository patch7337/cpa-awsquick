package models

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0923ModelsForAuthDoesNotResurrectAgentWithDifferentName(t *testing.T) {
	cfg := config.Default()
	cfg.ChatAgentName = "API Coding Bridge"
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()
	prov := NewProviderWithAuth(store, mgr)

	now := time.Now().UTC().Truncate(time.Second)
	cachedOld := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-new", RefreshToken: "rt-new",
		ChatAgentID: "arn:aws:quick:us-east-1:111111111111:agent/ag-old", ChatAgentName: "API Coding Bridge",
		ExpiresAt: now.Add(time.Hour), LastRefresh: now,
	}
	// Scenario B1: disk is older than cache AND has `{ChatAgentID: "", ChatAgentName: "NewAgent"}`.
	diskNewName := cachedOld
	diskNewName.AccessToken = "acc-old"
	diskNewName.RefreshToken = "rt-old"
	diskNewName.ChatAgentID = ""
	diskNewName.ChatAgentName = "NewAgent"
	diskNewName.ExpiresAt = now.Add(10 * time.Minute)
	diskNewName.LastRefresh = now.Add(-10 * time.Minute)
	rawDisk1, _ := diskNewName.MarshalStorage()

	mgr.RememberCredential("m1.json", cachedOld)
	resp1, err := prov.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID: "m1.json", AuthProvider: "awsquick", StorageJSON: rawDisk1,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth(okNewer) err: %v", err)
	}
	if len(resp1.AuthUpdate.StorageJSON) > 0 {
		parsed, ok, pErr := auth.ParseRawCredential(resp1.AuthUpdate.StorageJSON, "m1.json", cfg)
		if pErr != nil || !ok {
			t.Fatalf("ParseRawCredential(resp1) err=%v ok=%v", pErr, ok)
		}
		if parsed.ChatAgentID != "" || parsed.ChatAgentName != "NewAgent" {
			t.Fatalf("okNewer resurrected old agent: id=%q name=%q", parsed.ChatAgentID, parsed.ChatAgentName)
		}
	}

	// Scenario B2: equal LastRefresh (`GetLatestCached` branch) with `{ChatAgentID: "", ChatAgentName: "NewAgent"}`.
	diskEqual := cachedOld
	diskEqual.ChatAgentID = ""
	diskEqual.ChatAgentName = "NewAgent"
	rawDisk2, _ := diskEqual.MarshalStorage()
	mgr.RememberCredential("m2.json", cachedOld)
	resp2, err := prov.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID: "m2.json", AuthProvider: "awsquick", StorageJSON: rawDisk2,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth(GetLatestCached) err: %v", err)
	}
	if len(resp2.AuthUpdate.StorageJSON) > 0 {
		parsed, ok, pErr := auth.ParseRawCredential(resp2.AuthUpdate.StorageJSON, "m2.json", cfg)
		if pErr != nil || !ok {
			t.Fatalf("ParseRawCredential(resp2) err=%v ok=%v", pErr, ok)
		}
		if parsed.ChatAgentID != "" || parsed.ChatAgentName != "NewAgent" {
			t.Fatalf("GetLatestCached resurrected old agent: id=%q name=%q", parsed.ChatAgentID, parsed.ChatAgentName)
		}
	}
}

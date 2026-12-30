package models

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0917ModelsForAuthBlocksStaleProxyAuthUpdate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := config.NewStore(config.Default())
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()

	credA := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid-a", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a-stale", ProxyURL: "http://old.invalid:8080",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid-b", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b-live", ProxyURL: "http://b.invalid:8080",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	mgr.RememberCredential("work.json", credB)
	storageA, _ := credA.MarshalStorage()

	mp := NewProviderWithAuth(store, mgr)
	resp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "work.json",
		AuthProvider: auth.ProviderID,
		StorageJSON:  storageA,
		Attributes:   map[string]string{"proxy_url": "http://new.invalid:8080"},
	})
	if err != nil {
		t.Fatalf("ModelsForAuth err: %v", err)
	}
	if len(resp.AuthUpdate.StorageJSON) > 0 && strings.Contains(string(resp.AuthUpdate.StorageJSON), "rt-a-stale") {
		t.Fatalf("Auditor 3 #6: ModelsForAuth emitted stale Account A AuthUpdate over Account B: %s", string(resp.AuthUpdate.StorageJSON))
	}
	if cur, ok := mgr.GetLatestCached("work.json"); !ok || cur.AWSAccountID != "222222222222" || cur.ProxyURL != "http://b.invalid:8080" {
		t.Fatalf("Account B cache mutated: ok=%v cur=%+v", ok, cur)
	}
}

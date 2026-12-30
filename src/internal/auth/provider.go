package auth

import (
	"context"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/branding"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/outpost"
)

// Provider implements abi.AuthHandler for "awsquick".
type Provider struct {
	cfgStore *config.Store
	manager  *Manager
}

func NewProvider(cfgStore *config.Store, manager *Manager, logger outpost.Logger) *Provider {
	if manager == nil {
		manager = NewManager(cfgStore, logger)
	}
	return &Provider{
		cfgStore: cfgStore,
		manager:  manager,
	}
}

func (p *Provider) Manager() *Manager { return p.manager }

func (p *Provider) Identifier() string { return ProviderID }

func (p *Provider) Identifiers() []string { return []string{ProviderID} }

func (p *Provider) CredentialProviders() []string { return []string{ProviderID} }

func (p *Provider) AuthEntries() []abi.AuthProviderEntry {
	return []abi.AuthProviderEntry{
		{
			Identifier: ProviderID,
			Name:       branding.DisplayName,
			Logo:       branding.LogoDataURI(),
		},
	}
}

func (p *Provider) ParseAuth(_ context.Context, req abi.AuthParseRequest) (abi.AuthParseResponse, error) {
	if req.Provider != "" && req.Provider != ProviderID {
		return abi.AuthParseResponse{Handled: false}, nil
	}
	if p.manager != nil {
		p.manager.RecordHostProxy(req.Host.ProxyURL)
		p.manager.RecordHostAuthDir(req.Host.AuthDir)
	}
	cfg := p.cfgStore.Get()
	cred, ok, err := ParseRawCredential(req.RawJSON, req.FileName, cfg)
	if err != nil || !ok {
		return abi.AuthParseResponse{Handled: false}, nil
	}
	authData, err := PatchAuthData(req.FileName, req.RawJSON, nil, nil, cred, false)
	if err != nil {
		return abi.AuthParseResponse{Handled: false}, err
	}
	if authData.FileName == "" {
		authData.FileName = strings.TrimSpace(req.FileName)
	}
	authData.StorageJSON = append([]byte(nil), req.RawJSON...)
	return abi.AuthParseResponse{
		Handled: true,
		Auth:    authData,
	}, nil
}

func (p *Provider) StartLogin(ctx context.Context, req abi.AuthLoginStartRequest) (abi.AuthLoginStartResponse, error) {
	return p.manager.StartLogin(ctx, req)
}

func (p *Provider) PollLogin(ctx context.Context, req abi.AuthLoginPollRequest) (abi.AuthLoginPollResponse, error) {
	return p.manager.PollLogin(ctx, req)
}

func (p *Provider) RefreshAuth(ctx context.Context, req abi.AuthRefreshRequest) (abi.AuthRefreshResponse, error) {
	return p.manager.RefreshAuth(ctx, req)
}

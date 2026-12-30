package auth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func (m *Manager) updateAndPublishAgentViaWS(
	ctx context.Context,
	authID string,
	cfg config.Config,
	cred Credential,
	proxyURL, bareAgentID, name, description, instructions string,
	capabilities []any,
	skillIDs []string,
) error {
	bareAgentID = strings.TrimSpace(bareAgentID)
	if bareAgentID == "" {
		return fmt.Errorf("missing agent_id for WS update")
	}
	wsHost := cred.EffectiveWSHost(cfg)
	if wsHost == "" {
		return fmt.Errorf("missing ws_host for agent WS update")
	}
	snap := transport.AuthSnapshot{
		AuthID:           authID,
		Provider:         cred.NormalizedProvider(),
		Stage:            cred.NormalizedStage(),
		IDToken:          firstNonEmpty(cred.PreferredAIDPToken(), cred.AccessToken),
		ActorARN:         cred.ActorARN,
		OutpostID:        cred.EffectiveOutpostID(cfg),
		WSHost:           wsHost,
		WSPath:           cred.EffectiveWSPath(cfg),
		ClientInstanceID: cred.ClientInstanceID,
		ProxyURL:         proxyURL,
	}
	// Dial directly rather than via pool.DialEphemeral so best-effort background instruction
	// sync timeouts or transient failures never poison foreground account dial backoff,
	// while coordinating with accountgov so background WS never exceeds the 5-WS ceiling.
	releaseBg := func() {}
	if c := m.getCoordinator(); c != nil {
		releaseBg = c.AcquireBackgroundWS(authID)
	}
	defer releaseBg()
	conn, err := transport.Dial(ctx, snap, cfg, 15*time.Second, nil)
	if err != nil {
		return fmt.Errorf("dial ws for agent update: %w", err)
	}
	defer conn.Close()

	if err := conn.Send(map[string]any{
		"type": "create_agent_draft",
		"payload": map[string]any{
			"agent_id":            bareAgentID,
			"ccp_files_supported": true,
		},
	}); err != nil {
		return fmt.Errorf("send create_agent_draft: %w", err)
	}

	stage := "drafting"
	fallbackDelay := 1500 * time.Millisecond
	if m.agentPollInterval > 0 && m.agentPollInterval < 200*time.Millisecond {
		fallbackDelay = 50 * time.Millisecond
	}
	var publishFallback *time.Timer
	var publishFallbackCh <-chan time.Time
	stopPublishFallback := func() {
		if publishFallback != nil {
			publishFallback.Stop()
			publishFallback = nil
			publishFallbackCh = nil
		}
	}
	defer stopPublishFallback()

	triggerPublish := func() error {
		if stage != "updating" {
			return nil
		}
		stage = "publishing"
		stopPublishFallback()
		if err := conn.Send(map[string]any{
			"type": "publish_agent_draft",
			"payload": map[string]any{
				"agent_id": bareAgentID,
			},
		}); err != nil {
			return fmt.Errorf("send publish_agent_draft: %w", err)
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("agent update timed out in stage=%s: %w", stage, ctx.Err())
		case <-publishFallbackCh:
			if err := triggerPublish(); err != nil {
				return err
			}
		case ev, ok := <-conn.Events():
			if !ok {
				return fmt.Errorf("ws closed during agent update in stage=%s", stage)
			}
			if ev.Err != nil {
				return fmt.Errorf("ws error during agent update in stage=%s: %w", stage, ev.Err)
			}
			// Ignore account-level broadcast tool_call / mcp__client_tools / any session-scoped
			// or foreign-outpost frames so background agent-instruction sync never auto-refuses
			// sibling active turns or aborts on a sibling chat session's error frame.
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			if ft == "tool_call" || transport.HasAnyForeignSessionIdentity(ev.Frame, snap.OutpostID) {
				continue
			}
			// Fail-closed on session-less background agent WS publish sockets: never auto-refuse
			// inbound blocking RPCs so shared outposts cannot abort a sibling active turn.
			if _, _, handled := transport.AutoRefusalResponse(ev.Frame); handled {
				continue
			}
			switch ft {
			case "agent_draft_created":
				if stage == "drafting" {
					stage = "updating"
					if skillIDs == nil {
						skillIDs = []string{}
					}
					if capabilities == nil {
						capabilities = []any{}
					}
					updatePayload := map[string]any{
						"agent_id":     bareAgentID,
						"target":       "draft",
						"instructions": instructions,
						"skill_ids":    skillIDs,
						"capabilities": capabilities,
					}
					if strings.TrimSpace(name) != "" {
						updatePayload["name"] = strings.TrimSpace(name)
					}
					if strings.TrimSpace(description) != "" {
						updatePayload["description"] = strings.TrimSpace(description)
					}
					if err := conn.Send(map[string]any{
						"type":    "update_chat_agent_config",
						"payload": updatePayload,
					}); err != nil {
						return fmt.Errorf("send update_chat_agent_config: %w", err)
					}
					publishFallback = time.NewTimer(fallbackDelay)
					publishFallbackCh = publishFallback.C
				}
			case "agent_draft_saved":
				if err := triggerPublish(); err != nil {
					return err
				}
			case "publish_agent_draft_success":
				return nil
			case "create_agent_draft_error", "update_chat_agent_config_error", "publish_agent_draft_error", "error":
				return fmt.Errorf("upstream rejected agent update (%s): %s", ft, truncateErrBody(ev.Frame.Payload))
			}
		}
	}
}

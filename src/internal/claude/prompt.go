package claude

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/google/uuid"
)

func (e *Executor) ensureMediaUploaded(
	ctx context.Context,
	cfg config.Config,
	cred *auth.Credential,
	authID string,
	proxyURL string,
	media []MediaItem,
	minFromIndex int,
	uploadedRefs map[int]attachment.AttachmentRef,
	markerMap map[string]string,
	retriedAuth *bool,
) error {
	return e.ensureMediaUploadedWithCache(ctx, cfg, cred, authID, proxyURL, media, minFromIndex, uploadedRefs, markerMap, retriedAuth, nil)
}

func (e *Executor) ensureMediaUploadedWithCache(
	ctx context.Context,
	cfg config.Config,
	cred *auth.Credential,
	authID string,
	proxyURL string,
	media []MediaItem,
	minFromIndex int,
	uploadedRefs map[int]attachment.AttachmentRef,
	markerMap map[string]string,
	retriedAuth *bool,
	attCache *attachment.RequestCache,
) error {
	if len(media) == 0 {
		return nil
	}

	tenantURL := cred.EffectiveTenantURL(cfg)
	if cred.IsGateway() {
		for _, m := range media {
			if m.FromIndex < minFromIndex {
				continue
			}
			if _, done := markerMap[m.Placeholder]; done {
				continue
			}
			if m.SourceURL != "" && len(m.Data) == 0 && m.EncodedBase64 == "" {
				markerMap[m.Placeholder] = formatExternalURLFallbackMarker(m)
				continue
			}
			// Never silently discard binary images/PDFs on Gateway mode and cause model hallucination.
			return abi.NewError(
				abi.ErrorCodeRequestScoped,
				fmt.Sprintf("binary %s attachment %q is not supported on Gateway transport; use social/enterprise OAuth mode or text-only input", firstNonEmptyStr(m.MediaType, "media"), m.Filename),
				http.StatusBadRequest,
			)
		}
		return nil
	}
	if tenantURL == "" || e.uploader == nil {
		for _, m := range media {
			if m.FromIndex < minFromIndex {
				continue
			}
			if _, done := markerMap[m.Placeholder]; done {
				continue
			}
			if m.SourceURL != "" {
				markerMap[m.Placeholder] = formatExternalURLFallbackMarker(m)
			} else {
				markerMap[m.Placeholder] = fmt.Sprintf("[Attached %s omitted: uploader unavailable for %s (%s)]", firstNonEmptyStr(m.MediaType, "media"), m.Filename, m.Title)
			}
		}
		return nil
	}

	maxFromIdx := -1
	for _, m := range media {
		if m.FromIndex > maxFromIdx {
			maxFromIdx = m.FromIndex
		}
	}
	activeDecodedBytes := 0
	for idx, m := range media {
		if m.FromIndex < minFromIndex {
			continue
		}
		if _, already := uploadedRefs[idx]; already {
			continue
		}
		if _, hasMarker := markerMap[m.Placeholder]; hasMarker {
			continue
		}
		data := m.Data
		lazilyDecoded := false
		if len(data) == 0 && m.EncodedBase64 != "" {
			decoded, decErr := media[idx].EnsureDecoded()
			if decErr != nil {
				return abi.NewError(abi.ErrorCodeRequestScoped, decErr.Error(), http.StatusBadRequest)
			}
			data = decoded
			lazilyDecoded = true
		}
		isColdHistorical := maxFromIdx >= 0 && m.FromIndex < maxFromIdx
		if lazilyDecoded && isColdHistorical {
			defer media[idx].DropTemporaryDecoded()
		}
		if len(data) > 0 && !isColdHistorical {
			activeDecodedBytes += len(data)
			if activeDecodedBytes > maxTotalInlineMediaBytes {
				return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("aggregate inline media exceeds %d byte limit", maxTotalInlineMediaBytes), http.StatusBadRequest)
			}
		}
		mediaType := m.MediaType
		filename := m.Filename
		if len(data) == 0 && m.SourceURL != "" {
			var (
				fetched transport.SafeFetchedResource
				dlErr   error
				cached  bool
			)
			if attCache != nil {
				fetched, cached = attCache.GetFetchedURL(m.SourceURL, mediaType)
			}
			if !cached {
				fetched, dlErr = transport.FetchSafeExternalURL(
					ctx,
					cfg,
					proxyURL,
					m.SourceURL,
					mediaType,
					maxURLMediaDownloadBytes,
					urlMediaDownloadTimeout,
				)
				if dlErr == nil && attCache != nil {
					attCache.PutFetchedURL(m.SourceURL, mediaType, fetched)
				}
			}
			if dlErr != nil {
				if errors.Is(dlErr, transport.ErrSSRFBlocked) {
					return abi.NewError(abi.ErrorCodeRequestScoped, "external media URL blocked: private, loopback, or metadata host is not allowed", http.StatusBadRequest)
				}
				e.logWarn("external media url fetch failed; falling back to URL marker", map[string]any{
					"auth_id": authID,
					"error":   dlErr.Error(),
				})
				markerMap[m.Placeholder] = formatExternalURLFallbackMarker(m)
				continue
			}
			if imgErr := validateImageHeaderSafety(fetched.Data); imgErr != nil {
				return abi.NewError(abi.ErrorCodeRequestScoped, imgErr.Error(), http.StatusBadRequest)
			}
			data = fetched.Data
			mediaType = fetched.MediaType
			if fetched.URLBasename != "" {
				filename = fetched.URLBasename
			} else if strings.TrimSpace(filename) == "" {
				filename = "external." + extensionForMIME(mediaType, "")
			}
		}
		if len(data) == 0 {
			return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("media attachment %q payload is empty", filename), http.StatusBadRequest)
		}

		var (
			ref    attachment.AttachmentRef
			err    error
			hitRef bool
		)
		lineageKey := cred.AccountLineageKey()
		if attCache != nil {
			ref, hitRef = attCache.TakeUnboundUpload(authID, lineageKey, tenantURL, filename, mediaType, data)
		}
		if !hitRef {
			bearer := firstNonEmptyStr(cred.PreferredAIDPToken(), cred.AccessToken)
			ref, err = e.uploader.Upload(ctx, cfg, tenantURL, bearer, proxyURL, filename, mediaType, data)
			if err != nil {
				if isRetryableAuthCode(AsABIOrNil(err)) && !*retriedAuth && cred.RefreshToken != "" && e.authMgr != nil {
					*retriedAuth = true
					refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, authID, *cred, proxyURL)
					if rErr != nil {
						return rErr
					}
					*cred = refreshed
					lineageKey = cred.AccountLineageKey()
					bearer = firstNonEmptyStr(cred.PreferredAIDPToken(), cred.AccessToken)
					ref, err = e.uploader.Upload(ctx, cfg, tenantURL, bearer, proxyURL, filename, mediaType, data)
				}
			}
			if err != nil {
				return err
			}
		}
		uploadedRefs[idx] = ref
		if lazilyDecoded && isColdHistorical {
			media[idx].DropTemporaryDecoded()
		}
		metaExtra := ""
		if m.Title != "" {
			metaExtra += ", title=" + m.Title
		}
		if m.Context != "" {
			metaExtra += ", context=" + m.Context
		}
		markerMap[m.Placeholder] = "[Attached file: " + ref.Filename + " (media_type=" + ref.ContentType + ", attachment_id=" + ref.AttachmentID + metaExtra + ")]"
	}
	return nil
}

func formatExternalURLFallbackMarker(m MediaItem) string {
	extra := ""
	if m.Title != "" {
		extra = " title=" + m.Title
	}
	return "[External media URL" + extra + ": " + m.SourceURL + "]"
}

// resolveAccountProxyState delegates to auth.ResolveAccountProxyState (single source of truth
// for tri-state account/request-scoped proxy configuration).
func resolveAccountProxyState(req abi.ExecutorRequest, cred auth.Credential) auth.AccountProxyResolution {
	return auth.ResolveAccountProxyState(req.AuthAttributes, req.AuthMetadata, req.Metadata, cred.ProxyURL)
}

func resolveAccountProxyURL(req abi.ExecutorRequest, cred auth.Credential) string {
	return resolveAccountProxyState(req, cred).StorageValue()
}

func resolveEffectiveProxyURL(req abi.ExecutorRequest, cred auth.Credential, cfg config.Config, hostProxy ...string) string {
	hp := ""
	if len(hostProxy) > 0 {
		hp = hostProxy[0]
	}
	_, eff := auth.ResolveEffectiveProxy(req.AuthAttributes, req.AuthMetadata, req.Metadata, cred.ProxyURL, cfg.ProxyURL, hp)
	return eff
}

func strMapVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func (ts *turnSession) deliverAttachmentsToThread(
	ctx context.Context,
	bearer string,
	threadID string,
	refs []attachment.AttachmentRef,
) ([]attachment.AttachmentRef, error) {
	if ts.cred.IsGateway() || ts.exec.uploader == nil || len(refs) == 0 {
		return refs, nil
	}
	tenantURL := ts.cred.EffectiveTenantURL(ts.cfg)
	bound := make([]attachment.AttachmentRef, 0, len(refs))
	for _, ref := range refs {
		if strings.TrimSpace(ref.Path) != "" && ref.BoundOutOfBand {
			bound = append(bound, ref)
			continue
		}
		delivered, dErr := ts.exec.uploader.DeliverToThread(ctx, ts.cfg, tenantURL, bearer, ts.proxyURL, threadID, ref)
		if dErr != nil {
			return nil, dErr
		}
		delivered.BoundOutOfBand = true
		bound = append(bound, delivered)
	}
	return bound, nil
}

func (ts *turnSession) planIncognitoIncluded(plan session.AcquirePlan) bool {
	if ts == nil || ts.isTaskLane {
		return false
	}
	return ts.cfg.Incognito && !plan.IncognitoDowngraded
}

func (ts *turnSession) effectiveOutpostID() string {
	if ts == nil {
		return ""
	}
	return ts.cred.EffectiveOutpostID(ts.cfg)
}

// effectiveWebSearchEnabled mirrors upstream effectiveWebSearch: a native web_search tool
// forces cloud web_search on; otherwise active client tools suppress it (cloud web_search
// conflicts with the client tool bridge); otherwise the configured default applies.
func (ts *turnSession) effectiveWebSearchEnabled() bool {
	if ts == nil {
		return false
	}
	if ts.parsed.HasNativeWebSearch {
		return true
	}
	if ts.hasActiveTools {
		return false
	}
	return ts.cfg.WebSearchEnabled
}

func (ts *turnSession) shouldEnableDirectChat(plan session.AcquirePlan, attachments []attachment.AttachmentRef) bool {
	if ts == nil || !ts.cfg.DirectChatForTools || !ts.hasActiveTools {
		return false
	}
	if len(attachments) > 0 || plan.HasThreadAttachments || ts.effectiveWebSearchEnabled() || ts.parsed.HasNativeWebFetch {
		return false
	}
	return true
}

func (ts *turnSession) buildUserMessageEnvelope(
	plan session.AcquirePlan,
	content string,
	attachments []attachment.AttachmentRef,
	customPrompt string,
) map[string]any {
	env, _ := ts.buildUserMessageEnvelopeWithID(plan, content, attachments, customPrompt)
	return env
}

func (ts *turnSession) buildUserMessageEnvelopeWithID(
	plan session.AcquirePlan,
	content string,
	attachments []attachment.AttachmentRef,
	customPrompt string,
) (map[string]any, string) {
	msgID := uuid.NewString()
	env := ts.buildUserMessageEnvelopeWithMode(
		plan.ThreadID,
		msgID,
		content,
		attachments,
		customPrompt,
		plan.Incognito,
		ts.planIncognitoIncluded(plan),
		ts.resolvedModel.AgentMode,
		ts.thinkingEffort,
		ts.resolvedModel.AutoRouting,
		ts.effectiveWebSearchEnabled(),
		ts.shouldEnableDirectChat(plan, attachments),
	)
	return env, msgID
}

// buildEditMessageEnvelope constructs an Amazon Quick native `edit_message` branching frame
// when the client retries or edits the last user turn on an existing warm thread.
func (ts *turnSession) buildEditMessageEnvelope(
	plan session.AcquirePlan,
	content string,
	attachments []attachment.AttachmentRef,
	customPrompt string,
) (map[string]any, string) {
	msgID := uuid.NewString()
	env := ts.buildUserMessageEnvelopeWithMode(
		plan.ThreadID,
		msgID,
		content,
		attachments,
		customPrompt,
		plan.Incognito,
		ts.planIncognitoIncluded(plan),
		ts.resolvedModel.AgentMode,
		ts.thinkingEffort,
		ts.resolvedModel.AutoRouting,
		ts.effectiveWebSearchEnabled(),
		ts.shouldEnableDirectChat(plan, attachments),
	)
	env["type"] = "edit_message"
	if payload, ok := env["payload"].(map[string]any); ok {
		payload["original_message_id"] = plan.EditOriginalMessageID
		payload["root_session_id"] = plan.ThreadID
		delete(payload, "send_origin")
		delete(payload, "had_physical_input")
	}
	return env, msgID
}

func (ts *turnSession) buildIntermediateChunkEnvelope(
	plan session.AcquirePlan,
	content string,
) map[string]any {
	return ts.buildUserMessageEnvelopeWithMode(
		plan.ThreadID,
		uuid.NewString(),
		content,
		nil,
		"",
		plan.Incognito,
		ts.planIncognitoIncluded(plan),
		"fast",
		"off",
		false,
		false,
		false,
	)
}

func (ts *turnSession) buildUserMessageEnvelopeWithMode(
	threadID string,
	msgID string,
	content string,
	attachments []attachment.AttachmentRef,
	customPrompt string,
	incognitoVal bool,
	includeIncognito bool,
	agentMode string,
	thinkingEffort string,
	autoRouting bool,
	webSearchEnabled bool,
	directChat bool,
) map[string]any {
	var chatAgentID any = nil
	if !ts.isTaskLane && strings.TrimSpace(ts.effectiveChatAgentID) != "" {
		chatAgentID = strings.TrimSpace(ts.effectiveChatAgentID)
	}
	var customPromptVal any = nil
	if !ts.isTaskLane && strings.TrimSpace(customPrompt) != "" {
		customPromptVal = customPrompt
	}

	appVer := strings.TrimSpace(ts.cfg.ClientVersion)
	if appVer == "" {
		appVer = config.DefaultClientVersion
	}
	outID := ts.effectiveOutpostID()
	if strings.TrimSpace(msgID) == "" {
		msgID = uuid.NewString()
	}

	payload := map[string]any{
		"text":               content,
		"send_origin":        "programmatic",
		"had_physical_input": false,
		"surfaceType":        config.DefaultSurfaceType,
		"appVersion":         appVer,
		"clientInstanceId":   ts.cred.ClientInstanceID,
		"traceId":            uuid.NewString(),
		"message_id":         msgID,
		"thread_id":          threadID,
		"agent_mode":         agentMode,
		"thinking_effort":    thinkingEffort,
		"user_timezone":      ts.cfg.UserTimezone,
		"user_locale":        ts.cfg.UserLocale,
		"chat_agent_id":      chatAgentID,
		"auto_routing":       autoRouting,
		"web_search_enabled": webSearchEnabled,
		"pre_approved_tools": []string{},
		"preload_skills":     []string{},
		"panel_edits":        []any{},
		"custom_prompt":      customPromptVal,
	}
	if directChat {
		payload["direct_chat"] = true
	}
	if !ts.isTaskLane && includeIncognito && incognitoVal {
		payload["incognito"] = true
	}
	if len(attachments) > 0 {
		payload["attachments"] = attachments
	}
	if outID != "" {
		payload["outpostId"] = outID
		for k, v := range transport.CapabilityFlags() {
			payload[k] = v
		}
	}

	return map[string]any{
		"type":    "user_message",
		"payload": payload,
	}
}

package claude

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func (e *Executor) uploadNativeImageItem(
	ctx context.Context,
	ts *turnSession,
	threadID string,
	img MediaItem,
) (attachment.AttachmentRef, error) {
	data := img.Data
	if len(data) == 0 && img.EncodedBase64 != "" {
		decoded, decErr := img.EnsureDecoded()
		if decErr != nil {
			return attachment.AttachmentRef{}, abi.NewError(abi.ErrorCodeRequestScoped, decErr.Error(), http.StatusBadRequest)
		}
		data = decoded
	}
	mediaType := img.MediaType
	filename := strings.TrimSpace(img.Filename)
	if len(data) == 0 && strings.TrimSpace(img.SourceURL) != "" {
		var (
			fetched transport.SafeFetchedResource
			dlErr   error
			cached  bool
		)
		if ts.attCache != nil {
			fetched, cached = ts.attCache.GetFetchedURL(img.SourceURL, mediaType)
		}
		if !cached {
			fetched, dlErr = transport.FetchSafeExternalURL(
				ctx,
				ts.cfg,
				ts.proxyURL,
				img.SourceURL,
				mediaType,
				maxURLMediaDownloadBytes,
				urlMediaDownloadTimeout,
			)
			if dlErr == nil && ts.attCache != nil {
				ts.attCache.PutFetchedURL(img.SourceURL, mediaType, fetched)
			}
		}
		if dlErr != nil {
			if errors.Is(dlErr, transport.ErrSSRFBlocked) {
				return attachment.AttachmentRef{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked unsafe external media URL %q: %v", filename, dlErr), http.StatusBadRequest)
			}
			return attachment.AttachmentRef{}, fmt.Errorf("fetch external media %q: %w", filename, dlErr)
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
		return attachment.AttachmentRef{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("media attachment %q payload is empty", filename), http.StatusBadRequest)
	}
	if filename == "" {
		filename = "attachment." + extensionForMIME(mediaType, "bin")
	}
	if err := validateImageHeaderSafety(data); err != nil {
		return attachment.AttachmentRef{}, abi.NewError(abi.ErrorCodeRequestScoped, err.Error(), http.StatusBadRequest)
	}
	bearer := firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
	tenantURL := ts.cred.EffectiveTenantURL(ts.cfg)
	var (
		ref    attachment.AttachmentRef
		upErr  error
		hitRef bool
	)
	if ts.attCache != nil {
		ref, hitRef = ts.attCache.TakeUnboundUpload(ts.authID, ts.cred.AccountLineageKey(), tenantURL, filename, mediaType, data)
	}
	if !hitRef {
		ref, upErr = e.uploader.Upload(ctx, ts.cfg, tenantURL, bearer, ts.proxyURL, filename, mediaType, data)
		if upErr != nil && isRetryableAuthCode(AsABIOrNil(upErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
			ts.retries.auth = true
			if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
				ts.cred = refreshed
				bearer = firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
				tenantURL = ts.cred.EffectiveTenantURL(ts.cfg)
				ref, upErr = e.uploader.Upload(ctx, ts.cfg, tenantURL, bearer, ts.proxyURL, filename, mediaType, data)
			}
		}
		if upErr != nil {
			return attachment.AttachmentRef{}, upErr
		}
	}
	bound, bErr := e.uploader.DeliverToThread(ctx, ts.cfg, tenantURL, bearer, ts.proxyURL, threadID, ref)
	if bErr != nil && isRetryableAuthCode(AsABIOrNil(bErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
		ts.retries.auth = true
		if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
			ts.cred = refreshed
			bearer = firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
			tenantURL = ts.cred.EffectiveTenantURL(ts.cfg)
			bound, bErr = e.uploader.DeliverToThread(ctx, ts.cfg, tenantURL, bearer, ts.proxyURL, threadID, ref)
		}
	}
	if bErr != nil {
		if ts.attCache != nil && !isStrictClient4xxABI(bErr) {
			ts.attCache.PutUnboundUpload(ts.authID, ts.cred.AccountLineageKey(), tenantURL, filename, mediaType, data, ref)
		}
		return attachment.AttachmentRef{}, bErr
	}
	return bound, nil
}

func (e *Executor) prepareNativePath1(
	ctx context.Context,
	ts *turnSession,
	borrowed *nativeoutpost.ParkedSession,
	extracted nativeExtractedTurn,
	forcedToolName string,
	singleToolOnly bool,
) (prep *preparedNativeAttempt, handled bool, err error) {
	reg := nativeoutpost.NewToolRegistryWithPinned(ts.parsed.Raw.Tools, borrowed.DeviceName, forcedToolName, extracted.PinnedToolNames, nativeoutpost.MaxNativeOutpostTools)
	nextFP := reg.Fingerprint()
	target := ts.nativeAPITarget(borrowed.OutpostID, borrowed.WorkingSessionID)
	e.nativePool.UpdateSessionRuntime(borrowed, target, ts.cfg, nil, false)

	syncBorrowedAuth := func() {
		target = ts.nativeAPITarget(borrowed.OutpostID, borrowed.WorkingSessionID)
		e.nativePool.UpdateSessionRuntime(borrowed, target, ts.cfg, nil, false)
		if tc, ok := borrowed.Conn.(*transport.Conn); ok && !tc.IsCBOR() && target.BearerToken != "" {
			_ = tc.RefreshTokenNow(target.BearerToken)
		}
	}

	retireBorrowed := func(del bool) {
		e.nativePool.RetireSession(borrowed, del)
	}

	if !borrowed.Conn.Alive() {
		retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
		return nil, false, nil
	}

	if tc, ok := borrowed.Conn.(*transport.Conn); ok {
		if _, alive := tc.DrainStaleFrames(); !alive || !tc.Alive() {
			retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
			return nil, false, nil
		}
	}

	if !reg.IsEmpty() && nextFP != borrowed.RegisteredFingerprint {
		putParams := nativeoutpost.PutOutpostParams{
			OutpostID:    borrowed.OutpostID,
			Name:         borrowed.DeviceName,
			Capabilities: []any{reg.BuildCapabilityPayload()},
			Status:       "ONLINE",
		}
		if putErr := e.nativeAPI.PutOutpost(ctx, ts.cfg, target, putParams); putErr != nil {
			if isRetryableAuthCode(AsABIOrNil(putErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
				ts.retries.auth = true
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
					ts.cred = refreshed
					syncBorrowedAuth()
					putErr = e.nativeAPI.PutOutpost(ctx, ts.cfg, target, putParams)
				}
			}
			if putErr != nil {
				retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
				if isStrictClient4xxABI(putErr) {
					return nil, true, putErr
				}
				return nil, false, nil
			}
		}
		e.nativePool.UpdateRegisteredFingerprint(borrowed, nextFP)
	}

	knownAtts := e.nativePool.SnapshotKnownAttachments(borrowed)
	mediaLabel := func(m MediaItem) string {
		if strings.EqualFold(strings.TrimSpace(m.MediaType), "application/pdf") || strings.HasPrefix(strings.ToLower(m.MediaType), "text/") {
			return "document"
		}
		return "image"
	}

	var trailingUserAtts []attachment.AttachmentRef
	var trailingUserMarkers = make(map[string]string)
	var trailingFallbackNotes []string
	if len(extracted.TrailingUserImages) > 0 && e.uploader != nil {
		for i, img := range extracted.TrailingUserImages {
			prevAuth := ts.retries.auth
			ref, upErr := e.uploadNativeImageItem(ctx, ts, borrowed.ThreadID, img)
			if !prevAuth && ts.retries.auth {
				syncBorrowedAuth()
			}
			if upErr != nil {
				if isStrictClient4xxABI(upErr) {
					retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
					return nil, true, upErr
				}
				if strings.TrimSpace(img.SourceURL) != "" {
					note := fmt.Sprintf("[External media URL: %s]", strings.TrimSpace(img.SourceURL))
					if img.Placeholder != "" {
						trailingUserMarkers[img.Placeholder] = note
					} else {
						trailingFallbackNotes = append(trailingFallbackNotes, note)
					}
					continue
				}
				if img.Placeholder != "" {
					trailingUserMarkers[img.Placeholder] = fmt.Sprintf("[Attachment upload unavailable: %s %d]", mediaLabel(img), i+1)
					continue
				}
				retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
				return nil, false, nil
			}
			if ref.Filename != "" || ref.Path != "" {
				trailingUserAtts = append(trailingUserAtts, ref)
				knownAtts = append(knownAtts, ref)
				if img.Placeholder != "" {
					trailingUserMarkers[img.Placeholder] = fmt.Sprintf("[Attached %s: %s (attachment_id=%s)]", mediaLabel(img), ref.Filename, ref.AttachmentID)
				}
			}
		}
	}

	frames := make([]map[string]any, 0, len(extracted.TrailingResults))
	for idx, tr := range extracted.TrailingResults {
		content := tr.Content
		var trAtts []attachment.AttachmentRef
		if len(tr.Images) > 0 && e.uploader != nil {
			for i, img := range tr.Images {
				prevAuth := ts.retries.auth
				ref, upErr := e.uploadNativeImageItem(ctx, ts, borrowed.ThreadID, img)
				if !prevAuth && ts.retries.auth {
					syncBorrowedAuth()
				}
				if upErr != nil {
					if isStrictClient4xxABI(upErr) {
						retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
						return nil, true, upErr
					}
					var note string
					if strings.TrimSpace(img.SourceURL) != "" {
						note = fmt.Sprintf("[External media URL: %s]", strings.TrimSpace(img.SourceURL))
					} else {
						note = fmt.Sprintf("[Attachment upload unavailable: %s %d]", mediaLabel(img), i+1)
					}
					if img.Placeholder != "" && strings.Contains(content, img.Placeholder) {
						content = strings.ReplaceAll(content, img.Placeholder, note)
					} else {
						content = strings.TrimSpace(content + "\n" + note)
					}
					continue
				}
				if ref.Filename != "" || ref.Path != "" {
					trAtts = append(trAtts, ref)
					knownAtts = append(knownAtts, ref)
					// Replace {{ATTACHMENT_MARKER_N}} placeholder with real uploaded filename/id (P0-2).
					note := fmt.Sprintf("[Attached %s: %s (attachment_id=%s)]", mediaLabel(img), ref.Filename, ref.AttachmentID)
					if img.Placeholder != "" && strings.Contains(content, img.Placeholder) {
						content = strings.ReplaceAll(content, img.Placeholder, note)
					}
				}
			}
		}
		if idx == len(extracted.TrailingResults)-1 {
			trAtts = append(trAtts, trailingUserAtts...)
			userNote := sanitizeOutboundTurnText(extracted.TrailingUserText)
			if len(trailingUserMarkers) > 0 && userNote != "" {
				userNote = replacePlaceholders(userNote, trailingUserMarkers)
			}
			if len(trailingFallbackNotes) > 0 {
				userNote = strings.TrimSpace(userNote + "\n" + strings.Join(trailingFallbackNotes, "\n"))
			}
			if userNote != "" {
				if content != "" {
					content += "\n\n[client user update]\n" + userNote
				} else {
					content = "[client user update]\n" + userNote
				}
			}
		}
		frames = append(frames, nativeoutpost.FitToolResultFrameForWire(tr.ToolUseID, content, tr.IsError, trAtts, nativeoutpost.MaxToolResultFrameBytes, ts.cred.IsGateway()))
	}

	if !borrowed.Conn.Alive() {
		retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
		return nil, false, nil
	}
	for _, fr := range frames {
		if sendErr := borrowed.Conn.Send(fr); sendErr != nil {
			retireBorrowed(ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
			return nil, false, nil
		}
	}
	e.nativePool.UpdateSessionRuntime(borrowed, target, ts.cfg, knownAtts, true)

	e.logInfo(fmt.Sprintf("native_outpost Path 1 resumed parked ws thread=%s outpost=%s tool_results=%d", borrowed.ThreadID, borrowed.OutpostID, len(frames)), map[string]any{
		"thread_id":  borrowed.ThreadID,
		"outpost_id": borrowed.OutpostID,
	})

	attempt := e.newPreparedNativeAttempt(ts, borrowed, reg, knownAtts, false, singleToolOnly, false, false)
	if waitErr := e.awaitNativeFirstEvent(ctx, ts, attempt); waitErr != nil {
		if ctx.Err() != nil {
			return nil, true, waitErr
		}
		if abiErr := AsABIOrNil(waitErr); abiErr != nil {
			if abiErr.Code == abi.ErrorCodeCredentialQuota ||
				abiErr.Code == abi.ErrorCodeTransientRateLimit ||
				abiErr.Code == abi.ErrorCodeForbidden ||
				isStrictClient4xxABI(abiErr) {
				return nil, true, waitErr
			}
			if isRetryableAuthCode(abiErr) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
				ts.retries.auth = true
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
					ts.cred = refreshed
				}
			}
		}
		e.logWarn("native_outpost Path 1 pre-commit failed; falling back cleanly to Path 2 err="+abi.RedactText(waitErr.Error()), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": borrowed.ThreadID,
		})
		return nil, false, nil
	}
	return attempt, true, nil
}

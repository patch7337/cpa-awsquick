package claude

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudeir"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/google/uuid"
)

const (
	defaultMaxNativePreloadRetries = 2
	maxNativeEmptyContinuations    = 4
	nativeSessionCreatedWait       = 750 * time.Millisecond
)

var (
	errNativePreloadMissed     = errors.New("native client_tools skill preload missed before model output")
	errNativeRetryableUI       = errors.New("upstream invoked harmless cloud UI reaction tool instead of registered client tool")
	errNativeIncognitoDowngrad = errors.New("upstream refused incognito mode on native_outpost turn")
	errNativeGuardrailRetry    = errors.New("transient automated-check guardrail on native_outpost turn")
)

// retryableNativeUIReactionTools lists harmless upstream cloud UI meta-tools (including
// v0.1.47 additions) that can safely trigger a 1-shot pre-commit retry or be ignored post-commit.
var retryableNativeUIReactionTools = map[string]struct{}{
	"ephemeral_react":          {},
	"task_react":               {},
	"message_react":            {},
	"open_agent_panel":         {},
	"show_agent_templates":     {},
	"propose_agent_shape":      {},
	"propose_workdir":          {},
	"get_surface_capabilities": {},
	"complete":                 {},
	"present_files":            {},
	"update_plan":              {},
	"todo_write":               {},
	"render_artifact":          {},
	"display_chart":            {},
	"ask_user_question":        {},
	"request_approval":         {},
}

type nativeTrailingToolResult struct {
	ToolUseID string
	Content   string
	IsError   bool
	Images    []MediaItem
}

type nativeExtractedTurn struct {
	StructuredHistory   []nativeoutpost.HistoryTurn
	ExtraSystemParts    []string
	TrailingResults     []nativeTrailingToolResult
	TrailingUserText    string
	TrailingUserImages  []MediaItem
	HasIncrementalDocs  bool
	HasEarlierMedia     bool
	LastUserStartMsgIdx int
	PinnedToolNames     []string
}

func (ts *turnSession) shouldUseNativeOutpost() bool {
	if ts == nil || !ts.hasActiveTools || ts.cred.IsGateway() || ts.isTaskLane || ts.resolvedModel.IsTaskLane() {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(ts.cfg.ToolBridgeMode), config.ToolBridgeModeNativeOutpost)
}

func extractNativeTurnStructure(parsed ParsedRequest) nativeExtractedTurn {
	var out nativeExtractedTurn
	msgs := parsed.Raw.Messages
	if len(msgs) == 0 {
		return out
	}

	lastUserStart := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		role := strings.ToLower(strings.TrimSpace(msgs[i].Role))
		if role == "" {
			role = "user"
		}
		if role != "user" && role != "assistant" {
			continue
		}
		if role == "user" {
			lastUserStart = i
		} else {
			break
		}
	}
	if lastUserStart < 0 {
		lastUserStart = len(msgs)
	}
	out.LastUserStartMsgIdx = lastUserStart

	mediaByMsg := make(map[int][]MediaItem, len(parsed.Media))
	for _, m := range parsed.Media {
		mediaByMsg[m.FromIndex] = append(mediaByMsg[m.FromIndex], m)
	}
	mediaCursors := make(map[int]int, len(mediaByMsg))
	nextMedia := func(msgIdx int) (MediaItem, bool) {
		list := mediaByMsg[msgIdx]
		pos := mediaCursors[msgIdx]
		if pos >= len(list) {
			return MediaItem{}, false
		}
		mediaCursors[msgIdx] = pos + 1
		return list[pos], true
	}
	var allAssistantTools []string

	for msgIdx, msg := range msgs {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role == "" {
			role = "user"
		}
		if role == "system" {
			blocks, _, _, _, _ := extractNativeMessageBlocks(msg.Content, false, msgIdx, nextMedia)
			for _, b := range blocks {
				if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
					out.ExtraSystemParts = append(out.ExtraSystemParts, strings.TrimSpace(b.Text))
				}
			}
			continue
		}
		if role != "user" && role != "assistant" {
			continue
		}
		inTrailingUser := role == "user" && msgIdx >= lastUserStart
		blocks, trailingRes, trailingImgs, hasDocs, hasMedia := extractNativeMessageBlocks(msg.Content, inTrailingUser, msgIdx, nextMedia)
		if !inTrailingUser && (hasMedia || hasDocs) {
			out.HasEarlierMedia = true
		}
		if role == "assistant" && len(blocks) == 0 {
			// Always preserve empty assistant turns as placeholders so adjacent user turns never
			// collapse together and get dropped when splitting priorTurns vs trailing user_message.
			blocks = []nativeoutpost.HistoryBlock{{Type: "text", Text: "[...]"}}
		}
		if len(blocks) > 0 {
			if n := len(out.StructuredHistory); n > 0 && out.StructuredHistory[n-1].Role == role {
				out.StructuredHistory[n-1].Blocks = append(out.StructuredHistory[n-1].Blocks, blocks...)
			} else {
				out.StructuredHistory = append(out.StructuredHistory, nativeoutpost.HistoryTurn{
					Role:   role,
					Blocks: blocks,
				})
			}
		}
		if role == "assistant" {
			for _, b := range blocks {
				if b.Type == "tool_use" && strings.TrimSpace(b.Name) != "" {
					allAssistantTools = append(allAssistantTools, strings.TrimSpace(b.Name))
				}
			}
		}
		if inTrailingUser {
			out.TrailingResults = append(out.TrailingResults, trailingRes...)
			out.TrailingUserImages = append(out.TrailingUserImages, trailingImgs...)
			if hasDocs {
				out.HasIncrementalDocs = true
			}
		}
	}

	if len(allAssistantTools) > 0 {
		seenPinned := make(map[string]struct{}, len(allAssistantTools))
		pinned := make([]string, 0, len(allAssistantTools))
		for i := len(allAssistantTools) - 1; i >= 0; i-- {
			name := allAssistantTools[i]
			if _, dup := seenPinned[name]; dup {
				continue
			}
			seenPinned[name] = struct{}{}
			pinned = append(pinned, name)
		}
		out.PinnedToolNames = pinned
	}
	if n := len(out.StructuredHistory); n > 0 && out.StructuredHistory[n-1].Role == "user" {
		var txtParts []string
		for _, b := range out.StructuredHistory[n-1].Blocks {
			if (b.Type == "text" || b.Type == "image") && strings.TrimSpace(b.Text) != "" {
				txtParts = append(txtParts, b.Text)
			}
		}
		out.TrailingUserText = strings.TrimSpace(strings.Join(txtParts, "\n"))
	}
	return out
}

func rawMessageHasThinkingOnly(raw json.RawMessage) bool {
	var blocks []RawContentBlock
	if json.Unmarshal(raw, &blocks) != nil || len(blocks) == 0 {
		return false
	}
	for _, b := range blocks {
		bt := strings.ToLower(strings.TrimSpace(b.Type))
		if bt == "thinking" || bt == "redacted_thinking" {
			return true
		}
	}
	return false
}

// extractNativeToolResultIR extracts text, media items (images AND documents, P0-2), and
// whether any document block was present inside a tool_result payload.
func extractNativeToolResultIR(
	raw json.RawMessage,
	msgIdx int,
	nextMedia func(int) (MediaItem, bool),
	depth int,
) (string, []MediaItem, bool) {
	if depth > maxNestedContentDepth {
		return "", nil, false
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil, false
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s, nil, false
		}
		return "", nil, false
	}
	if !strings.HasPrefix(trimmed, "[") {
		return trimmed, nil, false
	}
	var blocks []RawContentBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return "", nil, false
	}
	var parts []string
	var media []MediaItem
	hasDocs := false
	for _, b := range blocks {
		bt := strings.ToLower(strings.TrimSpace(b.Type))
		switch bt {
		case "text", "input_text", "":
			if b.Text != "" {
				parts = append(parts, b.Text)
			}
		case "image", "document":
			if bt == "document" {
				hasDocs = true
			}
			if consumesParsedMediaItem(b) {
				if item, ok := nextMedia(msgIdx); ok {
					parts = append(parts, item.Placeholder)
					media = append(media, item)
					continue
				}
			}
			if bt == "document" {
				if _, marker, _, err := extractMediaBlock(b, msgIdx, new(int), nil); err == nil && strings.TrimSpace(marker) != "" {
					parts = append(parts, marker)
					continue
				}
			}
			parts = append(parts, "["+bt+"]")
		case "search_result", "tool_result", "web_search_tool_result", "web_fetch_tool_result",
			"mcp_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result",
			"text_editor_code_execution_tool_result", "tool_search_tool_result":
			subText, subMedia, subDocs := extractNativeToolResultIR(b.Content, msgIdx, nextMedia, depth+1)
			media = append(media, subMedia...)
			if subDocs {
				hasDocs = true
			}
			if subText == "" && b.Text != "" {
				subText = b.Text
			}
			if subText != "" {
				parts = append(parts, subText)
			}
		default:
			if b.Text != "" {
				parts = append(parts, b.Text)
			}
		}
	}
	return strings.Join(parts, "\n\n"), media, hasDocs
}

func consumesParsedMediaItem(b RawContentBlock) bool {
	if b.Source == nil {
		return false
	}
	srcType := strings.ToLower(strings.TrimSpace(b.Source.Type))
	if srcType == "base64" {
		return strings.TrimSpace(b.Source.Data) != ""
	}
	if srcType == "url" {
		lu := strings.ToLower(strings.TrimSpace(b.Source.URL))
		return strings.HasPrefix(lu, "http://") || strings.HasPrefix(lu, "https://")
	}
	return false
}

func extractNativeMessageBlocks(
	raw json.RawMessage,
	captureTrailing bool,
	msgIdx int,
	nextMedia func(int) (MediaItem, bool),
) ([]nativeoutpost.HistoryBlock, []nativeTrailingToolResult, []MediaItem, bool, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil, nil, false, false
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return []nativeoutpost.HistoryBlock{{Type: "text", Text: s}}, nil, nil, false, false
		}
		return nil, nil, nil, false, false
	}
	var rawBlocks []RawContentBlock
	if json.Unmarshal(raw, &rawBlocks) != nil {
		return nil, nil, nil, false, false
	}

	var blocks []nativeoutpost.HistoryBlock
	var trailingRes []nativeTrailingToolResult
	var trailingImgs []MediaItem
	hasDocs := false
	hasMedia := false

	for _, b := range rawBlocks {
		bType := strings.ToLower(strings.TrimSpace(b.Type))
		switch bType {
		case "thinking", "redacted_thinking", "container_upload":
			continue
		case "text", "input_text", "":
			if b.Text != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: b.Text})
			}
		case "compaction":
			cText := strings.TrimSpace(b.Text)
			if cText == "" && len(b.Content) > 0 {
				var s string
				if json.Unmarshal(b.Content, &s) == nil {
					cText = strings.TrimSpace(s)
				}
			}
			if cText != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: "[compaction summary]\n" + cText})
			}
		case "search_result":
			var parts []string
			if t := strings.TrimSpace(b.Title); t != "" {
				parts = append(parts, t)
			}
			subText, subMedia, subDocs := extractNativeToolResultIR(b.Content, msgIdx, nextMedia, 1)
			if len(subMedia) > 0 {
				hasMedia = true
				if captureTrailing {
					trailingImgs = append(trailingImgs, subMedia...)
				}
			}
			if subDocs {
				hasDocs = true
			}
			if len(subMedia) > 0 && subText != "" {
				parts = append(parts, subText)
			} else if b.Text != "" {
				parts = append(parts, b.Text)
			} else if subText != "" {
				parts = append(parts, subText)
			}
			if len(parts) > 0 {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: strings.Join(parts, "\n")})
			}
		case "tool_reference":
			if refName := firstNonEmptyStr(b.ToolName, b.Name, b.Text); refName != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: "[tool_reference: " + refName + "]"})
			}
		case "web_search_tool_result", "web_fetch_tool_result", "mcp_tool_result",
			"code_execution_tool_result", "bash_code_execution_tool_result",
			"text_editor_code_execution_tool_result", "tool_search_tool_result":
			trText, trMedia, trDocs := extractNativeToolResultIR(b.Content, msgIdx, nextMedia, 1)
			if len(trMedia) > 0 {
				hasMedia = true
				if captureTrailing {
					trailingImgs = append(trailingImgs, trMedia...)
				}
			}
			if trDocs {
				hasDocs = true
			}
			if len(trMedia) == 0 {
				if sText := claudeir.ExtractServerToolResultText(b.Content, b.Text); sText != "" && (bType != "mcp_tool_result" || trText == "" || strings.HasPrefix(strings.TrimSpace(trText), "{")) {
					trText = sText
				} else if trText == "" && b.Text != "" {
					trText = b.Text
				}
			} else if trText == "" && b.Text != "" {
				trText = b.Text
			}
			if trText != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: trText})
			}
		case "server_tool_use", "mcp_tool_use":
			name := firstNonEmptyStr(b.Name, b.ToolName, bType)
			blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: "[server_tool_use: " + name + "]"})
		case "image":
			hasMedia = true
			if consumesParsedMediaItem(b) {
				if item, ok := nextMedia(msgIdx); ok {
					blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "image", Text: item.Placeholder})
					if captureTrailing {
						trailingImgs = append(trailingImgs, item)
					}
					continue
				}
			}
			blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "image"})
		case "document":
			hasDocs = true
			if consumesParsedMediaItem(b) {
				hasMedia = true
				if item, ok := nextMedia(msgIdx); ok {
					blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: item.Placeholder})
					if captureTrailing {
						trailingImgs = append(trailingImgs, item)
					}
					continue
				}
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: "[attached document]"})
				continue
			}
			if _, marker, _, err := extractMediaBlock(b, msgIdx, new(int), nil); err == nil && strings.TrimSpace(marker) != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: marker})
			} else {
				hasMedia = true
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: "[attached document]"})
			}
		case "tool_use":
			var inputMap map[string]any
			if len(b.Input) > 0 {
				dec := json.NewDecoder(bytes.NewReader(b.Input))
				dec.UseNumber()
				_ = dec.Decode(&inputMap)
			}
			if inputMap == nil {
				inputMap = map[string]any{}
			}
			blocks = append(blocks, nativeoutpost.HistoryBlock{
				Type:  "tool_use",
				ID:    strings.TrimSpace(b.ID),
				Name:  strings.TrimSpace(b.Name),
				Input: inputMap,
			})
		case "tool_result":
			trText, trMedia, trDocs := extractNativeToolResultIR(b.Content, msgIdx, nextMedia, 1)
			if len(trMedia) > 0 {
				hasMedia = true
			}
			if trDocs {
				hasDocs = true
			}
			blocks = append(blocks, nativeoutpost.HistoryBlock{
				Type:         "tool_result",
				ToolUseID:    strings.TrimSpace(b.ToolUseID),
				Content:      trText,
				IsError:      b.IsError,
				HasImages:    len(trMedia) > 0 && (!trDocs || hasImageMedia(trMedia)),
				HasDocuments: trDocs,
			})
			if captureTrailing && strings.TrimSpace(b.ToolUseID) != "" {
				trailingRes = append(trailingRes, nativeTrailingToolResult{
					ToolUseID: strings.TrimSpace(b.ToolUseID),
					Content:   trText,
					IsError:   b.IsError,
					Images:    trMedia,
				})
			}
		default:
			if b.Text != "" {
				blocks = append(blocks, nativeoutpost.HistoryBlock{Type: "text", Text: b.Text})
			}
		}
	}
	return blocks, trailingRes, trailingImgs, hasDocs, hasMedia
}

func splitHistoryForNativeImport(turns []nativeoutpost.HistoryTurn) (prior []nativeoutpost.HistoryTurn, latestUserText string, endsWithToolResult bool) {
	if len(turns) == 0 {
		return nil, "", false
	}
	last := turns[len(turns)-1]
	if last.Role != "user" {
		return turns, "", false
	}
	hasTR := false
	hasNonTR := false
	for _, b := range last.Blocks {
		if b.Type == "tool_result" {
			hasTR = true
		} else {
			hasNonTR = true
		}
	}
	if !hasTR {
		var parts []string
		for _, b := range last.Blocks {
			if b.Type == "text" && b.Text != "" {
				parts = append(parts, b.Text)
			} else if b.Type == "image" {
				if strings.TrimSpace(b.Text) != "" {
					parts = append(parts, b.Text)
				} else {
					parts = append(parts, "[image]")
				}
			}
		}
		return turns[:len(turns)-1], strings.TrimSpace(strings.Join(parts, "\n")), false
	}
	if hasNonTR {
		onlyTR := make([]nativeoutpost.HistoryBlock, 0, len(last.Blocks))
		for _, b := range last.Blocks {
			if b.Type == "tool_result" {
				onlyTR = append(onlyTR, b)
			}
		}
		cp := append([]nativeoutpost.HistoryTurn(nil), turns[:len(turns)-1]...)
		cp = append(cp, nativeoutpost.HistoryTurn{Role: "user", Blocks: onlyTR})
		return cp, "", true
	}
	return turns, "", true
}

func (ts *turnSession) nativeAPITarget(outpostID, workingSessionID string) quickapi.Target {
	return quickapi.Target{
		TenantURL:        ts.cred.EffectiveTenantURL(ts.cfg),
		BearerToken:      firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken),
		ProxyURL:         ts.proxyURL,
		IsGateway:        ts.cred.IsGateway(),
		AWSAccountID:     ts.cred.EffectiveAWSAccountID(),
		OutpostID:        outpostID,
		WorkingSessionID: workingSessionID,
	}
}

func hasImageMedia(items []MediaItem) bool {
	for _, it := range items {
		mt := strings.ToLower(strings.TrimSpace(it.MediaType))
		if mt == "" || strings.HasPrefix(mt, "image/") {
			return true
		}
	}
	return false
}

func (ts *turnSession) buildNativeCleanSystemPrompt(extracted nativeExtractedTurn) string {
	rawParts := make([]string, 0, 1+len(extracted.ExtraSystemParts))
	if s := strings.TrimSpace(ts.parsed.SystemPrompt); s != "" {
		rawParts = append(rawParts, s)
	}
	rawParts = append(rawParts, extracted.ExtraSystemParts...)
	rawSys := joinNonEmptyPromptParts(rawParts...)
	dietMode := strings.ToLower(strings.TrimSpace(ts.cfg.SystemPromptDiet))
	if dietMode == "strip" {
		envInputs := append([]string(nil), rawParts...)
		if extracted.TrailingUserText != "" {
			if rems, _ := splitLargeSystemReminders(extracted.TrailingUserText); len(rems) > 0 {
				envInputs = append(envInputs, rems...)
			} else {
				envInputs = append(envInputs, extracted.TrailingUserText)
			}
		}
		envSum := promptdiet.ExtractWorkspaceEnvironmentSummary(envInputs...)
		return promptdiet.CompileSystemPrompt(rawSys, promptdiet.CompileOptions{
			Mode:                "strip",
			HasActiveTools:      true,
			WorkspaceEnvSummary: envSum,
		}).Text
	}
	return promptdiet.CompileSystemPrompt(rawSys, promptdiet.CompileOptions{
		Mode:           dietMode,
		HasActiveTools: true,
	}).Text
}

func (ts *turnSession) buildNativeUserMessage(
	threadID string,
	outpostID string,
	content string,
	attachments []attachment.AttachmentRef,
	customPrompt string,
	incognito bool,
) map[string]any {
	appVer := strings.TrimSpace(ts.cfg.ClientVersion)
	if appVer == "" {
		appVer = config.DefaultClientVersion
	}
	var chatAgentID any
	if strings.TrimSpace(ts.effectiveChatAgentID) != "" {
		chatAgentID = strings.TrimSpace(ts.effectiveChatAgentID)
	}
	var customPromptVal any
	if strings.TrimSpace(customPrompt) != "" {
		customPromptVal = customPrompt
	}

	payload := map[string]any{
		"text":               content,
		"send_origin":        "composer",
		"had_physical_input": true,
		"surfaceType":        config.DefaultSurfaceType,
		"outpostId":          outpostID,
		"appVersion":         appVer,
		"clientInstanceId":   ts.cred.ClientInstanceID,
		"traceId":            uuid.NewString(),
		"message_id":         uuid.NewString(),
		"thread_id":          threadID,
		"agent_mode":         ts.resolvedModel.AgentMode,
		"thinking_effort":    ts.thinkingEffort,
		"user_timezone":      ts.cfg.UserTimezone,
		"user_locale":        ts.cfg.UserLocale,
		"chat_agent_id":      chatAgentID,
		"auto_routing":       ts.resolvedModel.AutoRouting,
		"web_search_enabled": ts.effectiveWebSearchEnabled(),
		"direct_chat":        false,
		"pre_approved_tools": []string{},
		"preload_skills":     append([]string(nil), nativeoutpost.NativePreloadSkills...),
		"panel_edits":        []any{},
		"custom_prompt":      customPromptVal,
	}
	if incognito {
		payload["incognito"] = true
	}
	if len(attachments) > 0 {
		payload["attachments"] = attachments
	}
	for k, v := range transport.CapabilityFlags() {
		payload[k] = v
	}
	return map[string]any{
		"type":    "user_message",
		"payload": payload,
	}
}

func (ts *turnSession) estimateNativeInputTokens() int {
	est := 16 + estimateStringTokens(ts.parsed.SystemPrompt)
	for _, t := range ts.parsed.Turns {
		est += estimateStringTokens(t.RenderedText)
	}
	return est
}

func (ts *turnSession) nativeBaseConvKey() string {
	if ts == nil {
		return ""
	}
	convFields := ts.parsed.ConversationFields()
	bucket := strings.TrimSpace(ts.toolBucket)
	if bucket == "" {
		bucket = "tools"
	}
	ck := strings.TrimSpace(ts.convKey)
	if strings.HasPrefix(ck, "cc_sess:") {
		return session.ScopeConversationKeyForThread(ck, convFields.FirstUserRawJSON, convFields.FirstTurnCanonical, bucket)
	}
	if session.IsExplicitConversationKey(ck) {
		return ck
	}
	userScope := ""
	if idx := strings.Index(ck, ":t0:"); idx > 0 {
		userScope = ck[:idx] + ":"
	} else if rest, ok := strings.CutPrefix(ck, "hash:"); ok {
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			userScope = "cs:" + rest[:slash] + ":"
		}
	} else if rest, ok := strings.CutPrefix(ck, "cs:"); ok {
		if colon := strings.IndexByte(rest, ':'); colon > 0 {
			userScope = "cs:" + rest[:colon] + ":"
		} else if slash := strings.IndexByte(rest, '/'); slash > 0 {
			userScope = "cs:" + rest[:slash] + ":"
		}
	}
	wsTag := ""
	if envSum := promptdiet.ExtractStaticWorkspaceAnchor(ts.parsed.SystemPrompt); envSum != "" {
		sum := sha256.Sum256([]byte(envSum))
		wsTag = "ws:" + hex.EncodeToString(sum[:6]) + ":"
	}
	if scoped := session.ScopeConversationKeyForThread("cc_sess:native", convFields.FirstUserRawJSON, convFields.FirstTurnCanonical, bucket); strings.Contains(scoped, ":f0:") {
		idx := strings.Index(scoped, ":f0:")
		return userScope + wsTag + "first:" + scoped[idx+4:]
	}
	if convFields.FirstTurnCanonical != "" {
		sum := sha256.Sum256([]byte(convFields.FirstTurnCanonical))
		return userScope + wsTag + "first:" + hex.EncodeToString(sum[:8])
	}
	return ck
}

func (ts *turnSession) acquireNativeConversationLock(ctx context.Context) (func(), error) {
	if ts == nil || strings.TrimSpace(ts.convKey) == "" {
		return nil, nil
	}
	lockKey := session.SessionKey{
		AuthID:          ts.authID,
		ConversationKey: firstNonEmptyStr(ts.nativeBaseConvKey(), ts.sessKey.ConversationKey),
	}
	release, err := ts.exec.sessionMgr.AcquireTurnLock(ctx, lockKey)
	if err != nil {
		if errors.Is(err, context.Canceled) && abi.HostDisconnected(ctx) {
			return nil, abi.NewError(abi.ErrorCodeConnectionLifecycle, "request canceled while waiting for native conversation turn lock", 499)
		}
		return nil, classifyTransportErrWithContext(ctx, err, false)
	}
	return release, nil
}

func (ts *turnSession) releaseInlineMediaBuffers() {
	if ts == nil {
		return
	}
	for i := range ts.parsed.Media {
		ts.parsed.Media[i].ReleaseBuffer()
	}
}

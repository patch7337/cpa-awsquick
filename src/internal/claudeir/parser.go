package claudeir

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

const (
	MaxInlineMediaBytes      = 20 << 20    // 20 MiB decoded cap per inline base64 media item
	MaxTotalInlineMediaBytes = 50 << 20    // 50 MiB aggregate decoded cap per active upload batch
	MaxImageDimension        = 32768       // reject absurd single-axis pixel dimensions
	MaxImagePixels           = 100_000_000 // 100 MP decompression/pixel-bomb ceiling
	MaxNestedContentDepth    = 4
)

type ThinkingSpec struct {
	Type         string `json:"type"`
	BudgetTokens int    `json:"budget_tokens,omitempty"`
	Display      string `json:"display,omitempty"`
}

type OutputFormatSpec struct {
	Type   string          `json:"type"` // "json_object" | "json_schema"
	Schema json.RawMessage `json:"schema,omitempty"`
}

type OutputConfigSpec struct {
	Effort string            `json:"effort,omitempty"`
	Format *OutputFormatSpec `json:"format,omitempty"`
}

type RawMessagesRequest struct {
	Model               string                `json:"model"`
	MaxTokens           int                   `json:"max_tokens,omitempty"`
	Stream              bool                  `json:"stream,omitempty"`
	ConversationID      string                `json:"conversation_id,omitempty"`
	ConversationIDCamel string                `json:"conversationId,omitempty"`
	ConversationIDUpper string                `json:"conversationID,omitempty"`
	SessionID           string                `json:"session_id,omitempty"`
	SessionIDCamel      string                `json:"sessionId,omitempty"`
	SessionIDUpper      string                `json:"sessionID,omitempty"`
	ThreadID            string                `json:"thread_id,omitempty"`
	ThreadIDCamel       string                `json:"threadId,omitempty"`
	ThreadIDUpper       string                `json:"threadID,omitempty"`
	System              json.RawMessage       `json:"system,omitempty"`
	Messages            []RawMessage          `json:"messages"`
	Tools               []tools.ToolDecl      `json:"tools,omitempty"`
	ToolChoice          *tools.ToolChoiceSpec `json:"tool_choice,omitempty"`
	Thinking            *ThinkingSpec         `json:"thinking,omitempty"`
	OutputConfig        *OutputConfigSpec     `json:"output_config,omitempty"`
	Metadata            map[string]any        `json:"metadata,omitempty"`
	StopSequences       []string              `json:"stop_sequences,omitempty"`
}

type RawMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type RawContentBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	Thinking  string          `json:"thinking,omitempty"`
	Title     string          `json:"title,omitempty"`
	Context   string          `json:"context,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	ToolName  string          `json:"tool_name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
	Source    *RawMediaSource `json:"source,omitempty"`
	URL       string          `json:"url,omitempty"`
	Stdout    string          `json:"stdout,omitempty"`
	Stderr    string          `json:"stderr,omitempty"`
}

type RawMediaSource struct {
	Type      string          `json:"type"`
	MediaType string          `json:"media_type,omitempty"`
	Data      string          `json:"data,omitempty"`
	URL       string          `json:"url,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
}

type MediaItem struct {
	Placeholder   string
	Filename      string
	MediaType     string
	Data          []byte
	EncodedBase64 string // retained lazily for historical turns until EnsureDecoded or ReleaseBuffer
	DecodedSize   int
	SourceURL     string
	Title         string
	Context       string
	FromIndex     int // message index in ParsedRequest.Turns
}

// EnsureDecoded materializes raw bytes for a lazily-stored historical base64 media item
// and validates its image header safety before upload.
func (m *MediaItem) EnsureDecoded() ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	if len(m.Data) > 0 {
		return m.Data, nil
	}
	if strings.TrimSpace(m.EncodedBase64) == "" {
		return nil, nil
	}
	raw, err := decodeBase64Flexible(m.EncodedBase64)
	if err != nil {
		return nil, fmt.Errorf("decode media base64 %q: %w", m.Filename, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty media base64 payload %q", m.Filename)
	}
	if len(raw) > MaxInlineMediaBytes {
		return nil, fmt.Errorf("media %q payload exceeds %d byte limit", m.Filename, MaxInlineMediaBytes)
	}
	if err := ValidateImageHeaderSafety(raw); err != nil {
		return nil, err
	}
	m.Data = raw
	m.DecodedSize = len(raw)
	return m.Data, nil
}

// ReleaseBuffer drops both decoded bytes and any retained base64 string so large media
// payloads are eligible for GC immediately after pre-commit upload completes.
func (m *MediaItem) ReleaseBuffer() {
	if m == nil {
		return
	}
	m.Data = nil
	m.EncodedBase64 = ""
}

// DropTemporaryDecoded releases decoded binary bytes while keeping EncodedBase64 intact
// so cold-history media can be re-materialized on a pre-commit or post-commit retry.
func (m *MediaItem) DropTemporaryDecoded() {
	if m == nil || m.EncodedBase64 == "" {
		return
	}
	m.Data = nil
}

type NormalizedTurn struct {
	Role          string
	CanonicalText string
	RenderedText  string
}

type ParsedRequest struct {
	Raw                RawMessagesRequest
	SystemPrompt       string
	Turns              []NormalizedTurn
	Media              []MediaItem
	HasNativeWebSearch bool
	HasNativeWebFetch  bool
}

func (p ParsedRequest) CanonicalSlice() []string {
	out := make([]string, len(p.Turns))
	for i, t := range p.Turns {
		out[i] = t.CanonicalText
	}
	return out
}

// ConversationFields builds pre-parsed conversation identity fields so Executor resolves
// conversation keys without re-parsing raw request JSON.
func (p ParsedRequest) ConversationFields() session.ParsedConversationFields {
	var (
		firstUserRaw json.RawMessage
		firstMsgRole string
		firstMsgRaw  json.RawMessage
	)
	if len(p.Raw.Messages) > 0 {
		firstMsgRole = strings.TrimSpace(p.Raw.Messages[0].Role)
		if firstMsgRole == "" {
			firstMsgRole = "user"
		}
		firstMsgRaw = p.Raw.Messages[0].Content
	}
	for _, msg := range p.Raw.Messages {
		r := strings.TrimSpace(msg.Role)
		if r == "" || strings.EqualFold(r, "user") {
			firstUserRaw = msg.Content
			break
		}
	}
	firstCanon := ""
	if len(p.Turns) > 0 {
		firstCanon = p.Turns[0].CanonicalText
	}
	firstNonEmpty := func(values ...string) string {
		for _, v := range values {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	return session.ParsedConversationFields{
		ConversationID:      firstNonEmpty(p.Raw.ConversationID, p.Raw.ConversationIDCamel, p.Raw.ConversationIDUpper),
		SessionID:           firstNonEmpty(p.Raw.SessionID, p.Raw.SessionIDCamel, p.Raw.SessionIDUpper),
		ThreadID:            firstNonEmpty(p.Raw.ThreadID, p.Raw.ThreadIDCamel, p.Raw.ThreadIDUpper),
		BodyMetadata:        p.Raw.Metadata,
		RawSystemJSON:       p.Raw.System,
		FirstUserRawJSON:    firstUserRaw,
		FirstMessageRole:    firstMsgRole,
		FirstMessageRawJSON: firstMsgRaw,
		SystemPrompt:        p.SystemPrompt,
		FirstTurnCanonical:  firstCanon,
		HasTurns:            len(p.Turns) > 0,
	}
}

// ParseClaudeRequest decodes an Anthropic /v1/messages JSON payload into normalized
// system instructions, turns, tool declarations, and binary media attachments.
// Historical turn media (< activeUserStartIdx) is lazily validated without retaining decoded
// buffers or inflating the 50 MiB active-turn upload cap.
func ParseClaudeRequest(rawBytes []byte) (ParsedRequest, error) {
	if len(bytes.TrimSpace(rawBytes)) == 0 {
		return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "empty Claude request payload", http.StatusBadRequest)
	}
	var raw RawMessagesRequest
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "invalid Claude request JSON: "+err.Error(), http.StatusBadRequest)
	}
	if len(raw.Messages) == 0 {
		return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "messages array must not be empty", http.StatusBadRequest)
	}

	var hasNativeWebSearch bool
	var hasNativeWebFetch bool
	if len(raw.Tools) > 0 {
		filtered := make([]tools.ToolDecl, 0, len(raw.Tools))
		for _, td := range raw.Tools {
			rawType := strings.ToLower(strings.TrimSpace(td.Type))
			if strings.HasPrefix(rawType, "web_search") {
				hasNativeWebSearch = true
				continue
			}
			if strings.HasPrefix(rawType, "web_fetch") {
				hasNativeWebFetch = true
				continue
			}
			if strings.HasPrefix(rawType, "tool_search_tool") ||
				strings.HasPrefix(rawType, "code_execution") ||
				rawType == "mcp_toolset" ||
				strings.HasPrefix(rawType, "advisor_202") {
				continue
			}
			hasSchema := len(bytes.TrimSpace(td.InputSchema)) > 0 && string(bytes.TrimSpace(td.InputSchema)) != "null"
			if !hasSchema {
				if defName, defSchema, okBuiltin := DefaultAnthropicClientBuiltinTool(rawType); okBuiltin {
					if strings.TrimSpace(td.Name) == "" {
						td.Name = defName
					}
					td.InputSchema = defSchema
				}
			}
			if strings.TrimSpace(td.Name) == "" {
				continue
			}
			filtered = append(filtered, td)
		}
		raw.Tools = filtered
	}

	if raw.ToolChoice != nil {
		tcType := strings.ToLower(strings.TrimSpace(raw.ToolChoice.Type))
		switch tcType {
		case "any":
			if len(raw.Tools) == 0 && !hasNativeWebSearch && !hasNativeWebFetch {
				return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "tool_choice=any requires at least one declared tool", http.StatusBadRequest)
			}
		case "tool":
			wantName := strings.TrimSpace(raw.ToolChoice.Name)
			if wantName == "" {
				return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "tool_choice=tool requires a non-empty tool name", http.StatusBadRequest)
			}
			if _, ok := tools.ResolveToolName(raw.Tools, wantName); !ok {
				matchesServer := (hasNativeWebSearch && strings.EqualFold(wantName, "web_search")) ||
					(hasNativeWebFetch && strings.EqualFold(wantName, "web_fetch"))
				if !matchesServer {
					return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("tool_choice=tool references undeclared tool %q", wantName), http.StatusBadRequest)
				}
			}
		}
	}

	sysPrompt, err := extractSystemPrompt(raw.System)
	if err != nil {
		return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "invalid system field: "+err.Error(), http.StatusBadRequest)
	}

	// Determine the start of the final contiguous trailing user turn group so only active
	// turn media is eagerly decoded against the 50 MiB aggregate active cap.
	activeUserStartIdx := len(raw.Messages)
	for i := len(raw.Messages) - 1; i >= 0; i-- {
		role := strings.ToLower(strings.TrimSpace(raw.Messages[i].Role))
		if role == "user" || role == "" {
			activeUserStartIdx = i
		} else if role == "assistant" {
			break
		}
	}

	upstreamAliases := tools.UpstreamToolAliases(raw.Tools)

	var turns []NormalizedTurn
	var media []MediaItem
	mediaSeq := 0
	activeMediaBytes := 0

	for msgIdx, msg := range raw.Messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role == "" {
			role = "user"
		}
		eagerMedia := msgIdx >= activeUserStartIdx
		text, canon, extractedMedia, err := extractMessageContentDepth(
			msg.Content, role, msgIdx, &mediaSeq, &activeMediaBytes, eagerMedia, upstreamAliases, 0,
		)
		if err != nil {
			return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("invalid message[%d] content: %v", msgIdx, err), http.StatusBadRequest)
		}
		turns = append(turns, NormalizedTurn{
			Role:          role,
			CanonicalText: role + ":" + canon,
			RenderedText:  text,
		})
		media = append(media, extractedMedia...)
	}

	hasSubstantiveInput := len(media) > 0
	for _, t := range turns {
		if strings.TrimSpace(t.RenderedText) != "" {
			hasSubstantiveInput = true
			break
		}
	}
	if !hasSubstantiveInput {
		return ParsedRequest{}, abi.NewError(abi.ErrorCodeRequestScoped, "messages must contain at least one non-empty text or media block", http.StatusBadRequest)
	}

	return ParsedRequest{
		Raw:                raw,
		SystemPrompt:       sysPrompt,
		Turns:              turns,
		Media:              media,
		HasNativeWebSearch: hasNativeWebSearch,
		HasNativeWebFetch:  hasNativeWebFetch,
	}, nil
}

// DefaultAnthropicClientBuiltinTool maps Anthropic versioned client-executed built-in tool
// types to their spec-accurate default name and JSON Schema.
func DefaultAnthropicClientBuiltinTool(rawType string) (defaultName string, schema json.RawMessage, ok bool) {
	switch {
	case strings.HasPrefix(rawType, "bash_202"):
		return "bash", json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","description":"Bash command to execute"},"restart":{"type":"boolean","description":"Restart the bash session"}}}`), true
	case rawType == "text_editor_20241022" || rawType == "text_editor_20250124":
		return "str_replace_editor", json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","enum":["view","create","str_replace","insert","undo_edit"]},"path":{"type":"string"},"file_text":{"type":"string"},"old_str":{"type":"string"},"new_str":{"type":"string"},"insert_line":{"type":"integer"},"view_range":{"type":"array","items":{"type":"integer"}}},"required":["command","path"]}`), true
	case strings.HasPrefix(rawType, "text_editor_2025") || strings.HasPrefix(rawType, "text_editor_2026"):
		// 20250429 / 20250728+ removed undo_edit and renamed default tool to str_replace_based_edit_tool.
		return "str_replace_based_edit_tool", json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","enum":["view","create","str_replace","insert"]},"path":{"type":"string"},"file_text":{"type":"string"},"old_str":{"type":"string"},"new_str":{"type":"string"},"insert_line":{"type":"integer"},"view_range":{"type":"array","items":{"type":"integer"}}},"required":["command","path"]}`), true
	case strings.HasPrefix(rawType, "computer_202"):
		return "computer", json.RawMessage(`{"type":"object","properties":{"action":{"type":"string"},"coordinate":{"type":"array","items":{"type":"integer"}},"start_coordinate":{"type":"array","items":{"type":"integer"}},"key":{"type":"string"},"hold_key":{"type":"string"},"text":{"type":"string"},"duration":{"type":"number"},"scroll_direction":{"type":"string"},"scroll_amount":{"type":"integer"},"region":{"type":"array","items":{"type":"integer"}}},"required":["action"]}`), true
	case strings.HasPrefix(rawType, "memory_202"):
		return "memory", json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","enum":["view","create","str_replace","insert","delete","rename"]},"path":{"type":"string"},"file_text":{"type":"string"},"old_str":{"type":"string"},"new_str":{"type":"string"},"old_path":{"type":"string"},"new_path":{"type":"string"},"insert_line":{"type":"integer"},"insert_text":{"type":"string"},"view_range":{"type":"array","items":{"type":"integer"}}},"required":["command"]}`), true
	default:
		return "", nil, false
	}
}

// BuildStructuredOutputConstraint renders a neutral top-level structured JSON constraint
// when Anthropic output_config.format (json_object / json_schema) is requested.
func BuildStructuredOutputConstraint(outputCfg *OutputConfigSpec) string {
	if outputCfg == nil || outputCfg.Format == nil {
		return ""
	}
	fmtType := strings.ToLower(strings.TrimSpace(outputCfg.Format.Type))
	switch fmtType {
	case "json_object":
		return "<structured_output_format type=\"json_object\">\nReturn a single valid JSON object matching the user's request, with no surrounding Markdown code fences or commentary.\n</structured_output_format>"
	case "json_schema":
		trimmed := bytes.TrimSpace(outputCfg.Format.Schema)
		if len(trimmed) == 0 || string(trimmed) == "null" {
			return "<structured_output_format type=\"json_object\">\nReturn a single valid JSON value matching the requested structure, with no surrounding Markdown code fences or commentary.\n</structured_output_format>"
		}
		var compact bytes.Buffer
		schemaStr := string(trimmed)
		if json.Compact(&compact, trimmed) == nil {
			schemaStr = compact.String()
		}
		return "<structured_output_format type=\"json_schema\">\nReturn a single valid JSON value strictly conforming to this JSON Schema, with no surrounding Markdown code fences or commentary:\n" + schemaStr + "\n</structured_output_format>"
	default:
		return ""
	}
}

func MapThinkingEffort(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, cfg config.Config) string {
	return MapThinkingEffortForMode(thinking, outputCfg, "", cfg)
}

func MapThinkingEffortForMode(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, agentMode string, cfg config.Config) string {
	return MapThinkingEffortWithHint(thinking, outputCfg, agentMode, "", cfg)
}

func MapThinkingEffortWithHint(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, agentMode, modelEffortHint string, cfg config.Config) string {
	mode := strings.ToLower(strings.TrimSpace(agentMode))
	if mode == "fast" {
		return "off"
	}

	var eff string
	if thinking != nil && strings.EqualFold(strings.TrimSpace(thinking.Type), "disabled") {
		eff = "off"
	} else if outputCfg != nil && normalizeEffort(outputCfg.Effort) != "" {
		eff = normalizeEffort(outputCfg.Effort)
	} else if hint := normalizeEffort(modelEffortHint); hint != "" {
		eff = hint
	} else if thinking != nil {
		switch strings.ToLower(strings.TrimSpace(thinking.Type)) {
		case "enabled":
			bt := thinking.BudgetTokens
			switch {
			case bt <= 0:
				eff = fallbackDefaultEffort(cfg)
			case bt <= 4096:
				eff = "low"
			case bt <= 16384:
				eff = "medium"
			case bt <= 32768:
				eff = "high"
			default:
				eff = "max"
			}
		case "adaptive":
			if strings.EqualFold(strings.TrimSpace(thinking.Display), "omitted") && mode == "balanced" {
				eff = "off"
			} else if mode == "balanced" {
				eff = "medium"
			} else {
				eff = "high"
			}
		default:
			eff = fallbackDefaultEffort(cfg)
		}
	} else {
		eff = fallbackDefaultEffort(cfg)
	}

	if mode == "advanced" && eff == "off" {
		return "high"
	}
	return eff
}

// NormalizeEffort normalizes thinking effort aliases ("off", "low", "medium", "high", "max").
func NormalizeEffort(s string) string {
	return normalizeEffort(s)
}

func normalizeEffort(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "none", "disabled":
		return "off"
	case "low":
		return "low"
	case "medium", "med":
		return "medium"
	case "high":
		return "high"
	case "max", "xhigh", "maximum":
		return "max"
	default:
		return ""
	}
}

func fallbackDefaultEffort(cfg config.Config) string {
	if e := normalizeEffort(cfg.DefaultThinkingEffort); e != "" {
		return e
	}
	return config.DefaultThinkingEffort
}

func extractSystemPrompt(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", err
		}
		return sanitizeSystemBlock(s), nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var blocks []RawContentBlock
		if err := json.Unmarshal(raw, &blocks); err != nil {
			return "", err
		}
		var parts []string
		for _, b := range blocks {
			if cleaned := sanitizeSystemBlock(b.Text); cleaned != "" {
				parts = append(parts, cleaned)
			}
		}
		return strings.Join(parts, "\n\n"), nil
	}
	return "", fmt.Errorf("unexpected system JSON shape")
}

func sanitizeSystemBlock(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	out := make([]string, 0, len(lines))
	var fence mdscan.FenceTracker
	for _, line := range lines {
		if !fence.FeedLine(line) && strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "x-anthropic-billing-header:") {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// ExtractServerToolResultText renders historical Anthropic server-tool result blocks
// (web_search_tool_result, web_fetch_tool_result, *code_execution_tool_result, tool_search_tool_result)
// into concise, lossless text without silently dropping results.
func ExtractServerToolResultText(raw json.RawMessage, fallbackText string) string {
	return extractServerToolResultTextDepth(raw, fallbackText, 0)
}

func extractServerToolResultTextDepth(raw json.RawMessage, fallbackText string, depth int) string {
	if depth > 8 {
		return strings.TrimSpace(fallbackText)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return strings.TrimSpace(fallbackText)
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return s
		}
	}
	if trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			var parts []string
			if stdout, ok := obj["stdout"].(string); ok && strings.TrimSpace(stdout) != "" {
				parts = append(parts, "stdout:\n"+strings.TrimSpace(stdout))
			}
			if stderr, ok := obj["stderr"].(string); ok && strings.TrimSpace(stderr) != "" {
				parts = append(parts, "stderr:\n"+strings.TrimSpace(stderr))
			}
			if srcMap, ok := obj["source"].(map[string]any); ok {
				if srcType, _ := srcMap["type"].(string); strings.EqualFold(strings.TrimSpace(srcType), "text") {
					if data, ok := srcMap["data"].(string); ok && strings.TrimSpace(data) != "" {
						parts = append(parts, strings.TrimSpace(data))
					}
				}
			}
			if docTitle, ok := obj["title"].(string); ok && strings.TrimSpace(docTitle) != "" {
				if _, hasURL := obj["url"]; !hasURL {
					parts = append([]string{strings.TrimSpace(docTitle)}, parts...)
				}
			}
			if refs, ok := obj["tool_references"].([]any); ok && len(refs) > 0 {
				for _, r := range refs {
					if rm, okM := r.(map[string]any); okM {
						if n, _ := rm["tool_name"].(string); strings.TrimSpace(n) != "" {
							parts = append(parts, "[TOOL_REFERENCE: "+strings.TrimSpace(n)+"]")
						}
					}
				}
			}
			if inner, ok := obj["content"]; ok {
				if ib, err := json.Marshal(inner); err == nil {
					if s := extractServerToolResultTextDepth(ib, "", depth+1); s != "" {
						parts = append(parts, s)
					}
				}
			}
			if urlStr, ok := obj["url"].(string); ok && strings.TrimSpace(urlStr) != "" {
				title, _ := obj["title"].(string)
				if strings.TrimSpace(title) != "" {
					parts = append([]string{fmt.Sprintf("[%s](%s)", strings.TrimSpace(title), strings.TrimSpace(urlStr))}, parts...)
				} else {
					parts = append([]string{strings.TrimSpace(urlStr)}, parts...)
				}
			}
			if errCode, ok := obj["error_code"].(string); ok && strings.TrimSpace(errCode) != "" {
				parts = append(parts, "error: "+strings.TrimSpace(errCode))
			}
			if len(parts) > 0 {
				return strings.Join(parts, "\n")
			}
		}
	}
	if trimmed[0] == '[' {
		var arr []map[string]any
		if json.Unmarshal(trimmed, &arr) == nil {
			var lines []string
			for _, item := range arr {
				typ, _ := item["type"].(string)
				if typ == "tool_reference" {
					if n, _ := item["tool_name"].(string); strings.TrimSpace(n) != "" {
						lines = append(lines, "[TOOL_REFERENCE: "+strings.TrimSpace(n)+"]")
					}
					continue
				}
				title, _ := item["title"].(string)
				urlStr, _ := item["url"].(string)
				txt, _ := item["text"].(string)
				var entry []string
				if strings.TrimSpace(title) != "" && strings.TrimSpace(urlStr) != "" {
					entry = append(entry, fmt.Sprintf("- [%s](%s)", strings.TrimSpace(title), strings.TrimSpace(urlStr)))
				} else if strings.TrimSpace(urlStr) != "" {
					entry = append(entry, "- "+strings.TrimSpace(urlStr))
				} else if strings.TrimSpace(title) != "" {
					entry = append(entry, "- "+strings.TrimSpace(title))
				}
				if strings.TrimSpace(txt) != "" {
					entry = append(entry, strings.TrimSpace(txt))
				}
				if inner, ok := item["content"]; ok {
					if ib, err := json.Marshal(inner); err == nil {
						if s := extractServerToolResultTextDepth(ib, "", depth+1); s != "" {
							entry = append(entry, s)
						}
					}
				}
				if len(entry) > 0 {
					lines = append(lines, strings.Join(entry, "\n"))
				}
			}
			if len(lines) > 0 {
				return strings.Join(lines, "\n")
			}
		}
	}
	if strings.TrimSpace(fallbackText) != "" {
		return strings.TrimSpace(fallbackText)
	}
	return ""
}

func extractMessageContentDepth(
	raw json.RawMessage,
	role string,
	msgIdx int,
	mediaSeq *int,
	activeMediaBytes *int,
	eagerMedia bool,
	upstreamAliases map[string]string,
	depth int,
) (rendered string, canonical string, items []MediaItem, err error) {
	if depth > MaxNestedContentDepth {
		return "", "", nil, fmt.Errorf("nested content depth exceeds limit (%d)", MaxNestedContentDepth)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", "", nil, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", "", nil, err
		}
		if s == "" {
			return "", "", nil, nil
		}
		canon := ""
		if norm := strings.TrimSpace(s); norm != "" {
			canon = "text:" + norm
		}
		return s, canon, nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return "", "", nil, fmt.Errorf("expected string or content block array")
	}

	var blocks []RawContentBlock
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return "", "", nil, err
	}

	var renderParts []string
	var canonParts []string
	for _, b := range blocks {
		bt := strings.ToLower(strings.TrimSpace(b.Type))
		switch bt {
		case "text", "input_text", "":
			if b.Text != "" {
				renderParts = append(renderParts, b.Text)
				if norm := strings.TrimSpace(b.Text); norm != "" {
					canonParts = append(canonParts, "text:"+norm)
				}
			}
		case "thinking", "redacted_thinking", "container_upload":
		case "compaction":
			compText := strings.TrimSpace(b.Text)
			if compText == "" && len(b.Content) > 0 {
				var cs string
				if json.Unmarshal(b.Content, &cs) == nil {
					compText = strings.TrimSpace(cs)
				}
			}
			if compText != "" {
				renderParts = append(renderParts, compText)
				canonParts = append(canonParts, "compaction:"+compText)
			}
		case "search_result":
			srBody, _, srMedia, srErr := extractToolResultContentDepth(b.Content, msgIdx, mediaSeq, activeMediaBytes, eagerMedia, depth+1)
			if srErr != nil {
				return "", "", nil, srErr
			}
			items = append(items, srMedia...)
			if srBody == "" {
				srBody = strings.TrimSpace(b.Text)
			}
			title := strings.TrimSpace(b.Title)
			if title != "" || srBody != "" {
				hdr := "[SEARCH_RESULT]"
				if title != "" {
					hdr = fmt.Sprintf("[SEARCH_RESULT title=%q]", title)
				}
				entry := hdr
				if srBody != "" {
					entry += ":\n" + srBody
				}
				renderParts = append(renderParts, entry)
				canonParts = append(canonParts, "search_result:"+title+":"+strings.TrimSpace(srBody))
			}
		case "tool_reference":
			refName := strings.TrimSpace(b.ToolName)
			if refName == "" {
				refName = strings.TrimSpace(b.Name)
			}
			if refName != "" {
				renderParts = append(renderParts, fmt.Sprintf("[TOOL_REFERENCE: %s]", refName))
				canonParts = append(canonParts, "tool_reference:"+refName)
			}
		case "tool_use":
			xml := tools.FormatToolUseAsHistory(b.ID, tools.AliasToolNameForUpstream(b.Name, upstreamAliases), b.Input)
			renderParts = append(renderParts, xml)
			canonParts = append(canonParts, fmt.Sprintf("tool_use:%s:%s:%s", b.ID, b.Name, canonicalizeJSONForDigest(b.Input)))
		case "tool_result":
			trText, trCanon, trMedia, trErr := extractToolResultContentDepth(b.Content, msgIdx, mediaSeq, activeMediaBytes, eagerMedia, depth+1)
			if trErr != nil {
				return "", "", nil, trErr
			}
			items = append(items, trMedia...)
			xml := tools.FormatToolResultAsHistory(b.ToolUseID, trText, b.IsError)
			renderParts = append(renderParts, xml)
			canonParts = append(canonParts, fmt.Sprintf("tool_result:%s:%v:%s", b.ToolUseID, b.IsError, trCanon))
		case "image", "document":
			item, marker, mCanon, mErr := ExtractMediaBlock(b, msgIdx, mediaSeq, activeMediaBytes, eagerMedia)
			if mErr != nil {
				return "", "", nil, mErr
			}
			if item != nil {
				items = append(items, *item)
			}
			renderParts = append(renderParts, marker)
			canonParts = append(canonParts, mCanon)
		case "server_tool_use":
			if name := strings.TrimSpace(b.Name); name != "" {
				renderParts = append(renderParts, fmt.Sprintf("[server tool call: %s]", name))
				canonParts = append(canonParts, fmt.Sprintf("server_tool_use:%s:%s:%s", b.ID, name, canonicalizeJSONForDigest(b.Input)))
			}
		case "web_search_tool_result", "web_fetch_tool_result", "mcp_tool_result",
			"code_execution_tool_result", "bash_code_execution_tool_result",
			"text_editor_code_execution_tool_result", "tool_search_tool_result":
			trText, trCanon, trMedia, trErr := extractToolResultContentDepth(b.Content, msgIdx, mediaSeq, activeMediaBytes, eagerMedia, depth+1)
			if trErr != nil {
				return "", "", nil, trErr
			}
			items = append(items, trMedia...)
			if len(trMedia) == 0 {
				if sText := ExtractServerToolResultText(b.Content, b.Text); sText != "" && (bt != "mcp_tool_result" || trText == "" || strings.HasPrefix(strings.TrimSpace(trText), "{")) {
					trText = sText
					trCanon = "text:" + strings.TrimSpace(sText)
				} else if trText == "" && b.Text != "" {
					trText = b.Text
					if norm := strings.TrimSpace(b.Text); norm != "" {
						trCanon = "text:" + norm
					}
				}
			} else if trText == "" && b.Text != "" {
				trText = b.Text
				if norm := strings.TrimSpace(b.Text); norm != "" {
					trCanon = "text:" + norm
				}
			}
			if trText != "" {
				renderParts = append(renderParts, trText)
				canonParts = append(canonParts, fmt.Sprintf("%s:%s:%s", bt, b.ToolUseID, trCanon))
			}
		default:
			if b.Text != "" {
				renderParts = append(renderParts, b.Text)
				if norm := strings.TrimSpace(b.Text); norm != "" {
					canonParts = append(canonParts, b.Type+":"+norm)
				}
			}
		}
	}

	return strings.Join(renderParts, "\n\n"), strings.Join(canonParts, "|"), items, nil
}

func extractToolResultContentDepth(raw json.RawMessage, msgIdx int, mediaSeq *int, activeMediaBytes *int, eagerMedia bool, depth int) (string, string, []MediaItem, error) {
	if depth > MaxNestedContentDepth {
		return "", "", nil, fmt.Errorf("nested tool_result content depth exceeds limit (%d)", MaxNestedContentDepth)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", "", nil, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", "", nil, err
		}
		if s == "" {
			return "", "", nil, nil
		}
		canon := ""
		if norm := strings.TrimSpace(s); norm != "" {
			canon = "text:" + norm
		}
		return s, canon, nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return extractMessageContentDepth(raw, "user", msgIdx, mediaSeq, activeMediaBytes, eagerMedia, nil, depth+1)
	}
	return trimmed, trimmed, nil, nil
}

func decodeBase64Flexible(trimmedData string) ([]byte, error) {
	rawData, err := base64.StdEncoding.DecodeString(trimmedData)
	if err != nil {
		rawData, err = base64.RawStdEncoding.DecodeString(trimmedData)
		if err != nil {
			return nil, err
		}
	}
	return rawData, nil
}

func estimateBase64DecodedLen(trimmedData string) int {
	n := len(trimmedData)
	if n == 0 {
		return 0
	}
	// Subtract padding and whitespace approximated tightly; actual check also runs on EnsureDecoded.
	pad := 0
	if n >= 1 && trimmedData[n-1] == '=' {
		pad++
	}
	if n >= 2 && trimmedData[n-2] == '=' {
		pad++
	}
	est := (n*3)/4 - pad
	if est < 0 {
		return 0
	}
	return est
}

// ExtractMediaBlock parses an image or document block. When eager is false (historical turn),
// base64 payloads are header-checked (first 64 bytes decoded) and retained lazily in EncodedBase64
// without counting against activeMediaBytes.
func ExtractMediaBlock(b RawContentBlock, msgIdx int, mediaSeq *int, activeMediaBytes *int, eager bool) (*MediaItem, string, string, error) {
	kind := strings.ToLower(strings.TrimSpace(b.Type))
	src := b.Source
	if src == nil {
		return nil, "[" + kind + " missing source]", kind + ":missing", nil
	}
	title := strings.TrimSpace(b.Title)
	docCtx := strings.TrimSpace(b.Context)
	switch strings.ToLower(strings.TrimSpace(src.Type)) {
	case "text", "content":
		textData := src.Data
		if strings.EqualFold(strings.TrimSpace(src.Type), "content") && len(src.Content) > 0 {
			var contentStr string
			var nested []RawContentBlock
			if json.Unmarshal(src.Content, &contentStr) == nil {
				textData = contentStr
			} else if json.Unmarshal(src.Content, &nested) == nil {
				var parts []string
				for _, nb := range nested {
					if nb.Text != "" {
						parts = append(parts, nb.Text)
					}
				}
				textData = strings.Join(parts, "\n")
			}
		}
		if textData == "" {
			textData = b.Text
		}
		sum := sha256.Sum256([]byte(textData))
		safeText := reAttachedDocClose.ReplaceAllStringFunc(textData, func(m string) string {
			return `<\/` + m[2:]
		})
		var docBuilder strings.Builder
		docBuilder.WriteString("<attached_document")
		if title != "" {
			docBuilder.WriteString(fmt.Sprintf(" title=%q", title))
		}
		if docCtx != "" {
			docBuilder.WriteString(fmt.Sprintf(" context=%q", docCtx))
		}
		docBuilder.WriteString(">\n")
		docBuilder.WriteString(safeText)
		docBuilder.WriteString("\n</attached_document>")
		return nil, docBuilder.String(), fmt.Sprintf("%s:text:%s", kind, hex.EncodeToString(sum[:8])), nil

	case "base64":
		trimmedData := strings.TrimSpace(src.Data)
		if trimmedData == "" {
			return nil, "", "", fmt.Errorf("empty %s base64 payload", kind)
		}
		cleanData := stripASCIIWhitespace(trimmedData)
		if cleanData == "" {
			return nil, "", "", fmt.Errorf("empty %s base64 payload", kind)
		}
		if base64.StdEncoding.DecodedLen(len(cleanData)) > MaxInlineMediaBytes+4 {
			return nil, "", "", fmt.Errorf("%s base64 payload exceeds %d byte limit", kind, MaxInlineMediaBytes)
		}
		*mediaSeq++
		mt := strings.TrimSpace(src.MediaType)
		if mt == "" {
			if kind == "document" {
				mt = "application/pdf"
			} else {
				mt = "image/png"
			}
		}
		ext := ExtensionForMIME(mt, kind)
		filename := fmt.Sprintf("%s_%d.%s", strings.ToLower(kind), *mediaSeq, ext)
		if safeTitle := sanitizeUploadTitle(title, ext); safeTitle != "" {
			filename = safeTitle
		}
		placeholder := fmt.Sprintf("{{ATTACHMENT_MARKER_%d}}", *mediaSeq)

		if !eager {
			// Historical turn media: validate decoded ceiling and leading image header bytes lazily.
			estLen := estimateBase64DecodedLen(cleanData)
			if estLen > MaxInlineMediaBytes {
				return nil, "", "", fmt.Errorf("%s base64 payload exceeds %d byte limit", kind, MaxInlineMediaBytes)
			}
			prefixLen := 128
			if prefixLen > len(cleanData) {
				prefixLen = len(cleanData)
			}
			prefixLen -= prefixLen % 4
			if prefixLen >= 4 {
				if headBytes, hErr := decodeBase64Flexible(cleanData[:prefixLen]); hErr == nil && len(headBytes) > 0 {
					// Validate PNG/GIF/WebP/BMP headers immediately; JPEG SOF may lie past 96B so skip JPEG truncation errors on prefix.
					if len(headBytes) < 2 || headBytes[0] != 0xff || headBytes[1] != 0xd8 {
						if err := ValidateImageHeaderSafety(headBytes); err != nil {
							return nil, "", "", err
						}
					}
				}
			}
			sum := sha256.Sum256([]byte(trimmedData))
			item := &MediaItem{
				Placeholder:   placeholder,
				Filename:      filename,
				MediaType:     mt,
				EncodedBase64: cleanData,
				DecodedSize:   estLen,
				Title:         title,
				Context:       docCtx,
				FromIndex:     msgIdx,
			}
			return item, placeholder, fmt.Sprintf("%s:%s:b64:%s", kind, mt, hex.EncodeToString(sum[:8])), nil
		}

		rawData, err := decodeBase64Flexible(cleanData)
		if err != nil {
			return nil, "", "", fmt.Errorf("decode %s base64: %w", kind, err)
		}
		if len(rawData) == 0 {
			return nil, "", "", fmt.Errorf("empty %s base64 payload", kind)
		}
		if len(rawData) > MaxInlineMediaBytes {
			return nil, "", "", fmt.Errorf("%s base64 payload exceeds %d byte limit", kind, MaxInlineMediaBytes)
		}
		if activeMediaBytes != nil {
			*activeMediaBytes += len(rawData)
			if *activeMediaBytes > MaxTotalInlineMediaBytes {
				return nil, "", "", fmt.Errorf("aggregate inline media exceeds %d byte limit", MaxTotalInlineMediaBytes)
			}
		}
		if err := ValidateImageHeaderSafety(rawData); err != nil {
			return nil, "", "", err
		}
		sum := sha256.Sum256([]byte(trimmedData))
		item := &MediaItem{
			Placeholder: placeholder,
			Filename:    filename,
			MediaType:   mt,
			Data:        rawData,
			DecodedSize: len(rawData),
			Title:       title,
			Context:     docCtx,
			FromIndex:   msgIdx,
		}
		return item, placeholder, fmt.Sprintf("%s:%s:b64:%s", kind, mt, hex.EncodeToString(sum[:8])), nil

	case "url":
		rawURL := strings.TrimSpace(src.URL)
		lcURL := strings.ToLower(rawURL)
		if strings.HasPrefix(lcURL, "http://") || strings.HasPrefix(lcURL, "https://") {
			*mediaSeq++
			placeholder := fmt.Sprintf("{{ATTACHMENT_MARKER_%d}}", *mediaSeq)
			mt := strings.TrimSpace(src.MediaType)
			ext := ExtensionForMIME(mt, kind)
			filename := fmt.Sprintf("%s_%d.%s", strings.ToLower(kind), *mediaSeq, ext)
			if safeTitle := sanitizeUploadTitle(title, ext); safeTitle != "" {
				filename = safeTitle
			}
			item := &MediaItem{
				Placeholder: placeholder,
				Filename:    filename,
				MediaType:   mt,
				SourceURL:   rawURL,
				Title:       title,
				Context:     docCtx,
				FromIndex:   msgIdx,
			}
			return item, placeholder, fmt.Sprintf("%s:url:%s", kind, rawURL), nil
		}
		marker := fmt.Sprintf("[External %s URL: %s]", kind, rawURL)
		return nil, marker, fmt.Sprintf("%s:url:%s", kind, rawURL), nil

	case "file":
		return nil, "", "", abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("unsupported %s source type \"file\" (Anthropic Files API file_id cannot be fetched across cloud sessions)", kind), http.StatusBadRequest)

	default:
		return nil, fmt.Sprintf("[%s source=%s]", kind, src.Type), fmt.Sprintf("%s:%s", kind, src.Type), nil
	}
}

var reAttachedDocClose = regexp.MustCompile(`(?i)</\s*attached_document\s*>`)

func stripASCIIWhitespace(s string) string {
	if !strings.ContainsAny(s, " \t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ValidateImageHeaderSafety inspects PNG/GIF/JPEG/WebP/BMP dimension headers when present and
// rejects pixel bombs (dimensions > 32768 or total pixels > 100 MP) or malformed headers carrying
// real image magic bytes before upload/decoding.
func ValidateImageHeaderSafety(data []byte) error {
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		if len(data) < 24 || !bytes.Equal(data[12:16], []byte("IHDR")) {
			return fmt.Errorf("invalid or truncated png image header")
		}
		w := binary.BigEndian.Uint32(data[16:20])
		h := binary.BigEndian.Uint32(data[20:24])
		return checkImageDimensions("png", uint64(w), uint64(h))
	}
	if len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))) {
		if len(data) < 10 {
			return fmt.Errorf("invalid or truncated gif image header")
		}
		w := binary.LittleEndian.Uint16(data[6:8])
		h := binary.LittleEndian.Uint16(data[8:10])
		return checkImageDimensions("gif", uint64(w), uint64(h))
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		if len(data) < 20 {
			return fmt.Errorf("invalid or truncated webp image header")
		}
		chunk := string(data[12:16])
		switch chunk {
		case "VP8X":
			if len(data) < 30 {
				return fmt.Errorf("invalid or truncated webp VP8X header")
			}
			w := uint64(uint32(data[24])|uint32(data[25])<<8|uint32(data[26])<<16) + 1
			h := uint64(uint32(data[27])|uint32(data[28])<<8|uint32(data[29])<<16) + 1
			return checkImageDimensions("webp", w, h)
		case "VP8L":
			if len(data) < 25 || data[20] != 0x2f {
				return fmt.Errorf("invalid or truncated webp VP8L header")
			}
			bits := binary.LittleEndian.Uint32(data[21:25])
			w := uint64(bits&0x3fff) + 1
			h := uint64((bits>>14)&0x3fff) + 1
			return checkImageDimensions("webp", w, h)
		case "VP8 ":
			if len(data) < 30 || data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
				return fmt.Errorf("invalid or truncated webp VP8 header")
			}
			w := uint64(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff)
			h := uint64(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff)
			return checkImageDimensions("webp", w, h)
		}
		return nil
	}
	if len(data) >= 26 && data[0] == 'B' && data[1] == 'M' {
		dibSize := binary.LittleEndian.Uint32(data[14:18])
		if dibSize == 12 {
			w := uint64(binary.LittleEndian.Uint16(data[18:20]))
			h := uint64(binary.LittleEndian.Uint16(data[20:22]))
			return checkImageDimensions("bmp", w, h)
		}
		if dibSize >= 40 && len(data) >= 26 {
			rawW := int32(binary.LittleEndian.Uint32(data[18:22]))
			rawH := int32(binary.LittleEndian.Uint32(data[22:26]))
			if rawW < 0 {
				rawW = -rawW
			}
			if rawH < 0 {
				rawH = -rawH
			}
			return checkImageDimensions("bmp", uint64(rawW), uint64(rawH))
		}
	}
	if len(data) >= 4 && data[0] == 0xff && data[1] == 0xd8 {
		i := 2
		for i < len(data) {
			if data[i] != 0xff {
				return fmt.Errorf("malformed jpeg marker before SOF")
			}
			for i < len(data) && data[i] == 0xff {
				i++
			}
			if i >= len(data) {
				return fmt.Errorf("truncated jpeg marker before SOF")
			}
			marker := data[i]
			i++
			if marker == 0x00 {
				return fmt.Errorf("invalid jpeg stuffed byte before SOF")
			}
			if marker == 0xd9 || marker == 0xda {
				return fmt.Errorf("jpeg missing SOF dimension header")
			}
			if marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7) {
				continue
			}
			if i+2 > len(data) {
				return fmt.Errorf("truncated jpeg segment length")
			}
			segLen := int(binary.BigEndian.Uint16(data[i : i+2]))
			if segLen < 2 || i+segLen > len(data) {
				return fmt.Errorf("invalid jpeg segment length %d", segLen)
			}
			isSOF := (marker >= 0xc0 && marker <= 0xc3) ||
				(marker >= 0xc5 && marker <= 0xc7) ||
				(marker >= 0xc9 && marker <= 0xcb) ||
				(marker >= 0xcd && marker <= 0xcf)
			if isSOF {
				if segLen < 7 {
					return fmt.Errorf("truncated jpeg SOF segment")
				}
				h := binary.BigEndian.Uint16(data[i+3 : i+5])
				w := binary.BigEndian.Uint16(data[i+5 : i+7])
				return checkImageDimensions("jpeg", uint64(w), uint64(h))
			}
			i += segLen
		}
		return fmt.Errorf("jpeg missing SOF dimension header")
	}
	return nil
}

func checkImageDimensions(format string, w, h uint64) error {
	if w == 0 || h == 0 {
		return fmt.Errorf("invalid %s image dimensions (%dx%d)", format, w, h)
	}
	if w > MaxImageDimension || h > MaxImageDimension || w*h > MaxImagePixels {
		return fmt.Errorf("%s image dimensions (%dx%d) exceed safety limit", format, w, h)
	}
	return nil
}

func sanitizeUploadTitle(title, ext string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range title {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	res := strings.Trim(b.String(), "._")
	if res == "" {
		return ""
	}
	if !strings.Contains(res, ".") && ext != "" {
		res += "." + ext
	}
	return res
}

func ExtensionForMIME(mime, kind string) string {
	switch strings.ToLower(mime) {
	case "image/png":
		return "png"
	case "image/jpeg", "image/jpg":
		return "jpg"
	case "image/webp":
		return "webp"
	case "image/gif":
		return "gif"
	case "application/pdf":
		return "pdf"
	case "text/plain":
		return "txt"
	default:
		if kind == "document" {
			return "pdf"
		}
		return "bin"
	}
}

// CanonicalizeJSONForDigest produces a deterministic JSON representation for turn-hash stability.
func CanonicalizeJSONForDigest(raw json.RawMessage) string {
	return canonicalizeJSONForDigest(raw)
}

func canonicalizeJSONForDigest(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err == nil {
		val = normalizeJSONNumbersForDigest(val)
		if b, mErr := tools.MarshalJSONNoEscapeHTML(val); mErr == nil {
			return string(b)
		}
	}
	var buf bytes.Buffer
	if json.Compact(&buf, trimmed) == nil {
		return buf.String()
	}
	return string(trimmed)
}

func normalizeJSONNumbersForDigest(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			if f, err := x.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				if math.Trunc(f) == f && math.Abs(f) <= (1<<53) {
					return int64(f)
				}
			}
		}
		return x
	case map[string]any:
		for k, mv := range x {
			x[k] = normalizeJSONNumbersForDigest(mv)
		}
		return x
	case []any:
		for i, av := range x {
			x[i] = normalizeJSONNumbersForDigest(av)
		}
		return x
	default:
		return v
	}
}

package nativeoutpost

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// HistoryBlock represents one normalized structured content block for `store/sessions` import.
type HistoryBlock struct {
	Type         string         // "text" | "image" | "tool_use" | "tool_result"
	Text         string         // for "text"
	ID           string         // for "tool_use"
	Name         string         // for "tool_use"
	Input        map[string]any // for "tool_use"
	ToolUseID    string         // for "tool_result"
	Content      string         // for "tool_result"
	IsError      bool           // for "tool_result"
	HasImages    bool           // for "tool_result"
	HasDocuments bool           // for "tool_result"
}

// HistoryTurn represents one normalized user or assistant message in a conversation prefix.
type HistoryTurn struct {
	Role   string // "user" | "assistant"
	Blocks []HistoryBlock
}

var leadingThinkingRe = regexp.MustCompile(`(?is)^<thinking\b[^>]*>[\s\S]*?</thinking>\s*`)

func stripLeadingThinkingBlocks(text string) string {
	out := text
	for {
		trimmed := strings.TrimLeft(out, " \t\r\n")
		loc := leadingThinkingRe.FindStringIndex(trimmed)
		if loc == nil {
			break
		}
		out = trimmed[loc[1]:]
	}
	return strings.TrimSpace(out)
}

func deterministicEventID(prefix, threadID, seed string) string {
	sum := sha256.Sum256([]byte(threadID + "\x00" + seed))
	return prefix + "-" + hex.EncodeToString(sum[:16])
}

const maxHistoryToolResultBytes = 64 * 1024

func capHistoryToolResultText(text string) string {
	if len(text) <= maxHistoryToolResultBytes {
		return text
	}
	const notice = "\n...[truncated for history import]..."
	keep := maxHistoryToolResultBytes - len(notice)
	if keep < 0 {
		keep = 0
	}
	for keep > 0 && (text[keep]&0xc0) == 0x80 {
		keep--
	}
	return text[:keep] + notice
}

func formatToolResultText(content string, hasImages, hasDocuments bool) string {
	content = capHistoryToolResultText(content)
	var tags []string
	if hasImages {
		tags = append(tags, "[image]")
	}
	if hasDocuments {
		tags = append(tags, "[document]")
	}
	if len(tags) == 0 {
		return content
	}
	marker := strings.Join(tags, "\n")
	if strings.TrimSpace(content) == "" {
		return marker
	}
	return content + "\n" + marker
}

// BuildQuickHistoryEvents converts a validated structured conversation prefix into AWS Quick
// `store/sessions/{threadId}/events/batch` event objects.
//
// Enforces AWS Quick's strict turn invariants:
//   - Non-empty, starts with a "user" turn (no orphan tool_result).
//   - Strict role alternation ("user" -> "assistant" -> "user" -> ...).
//   - Every assistant tool_use is answered by a matching tool_result in the immediately following
//     user turn, and no unanswered trailing tool_use remains.
//
// Returns nil on any structural mismatch so the caller smoothly falls back to text replay.
func BuildQuickHistoryEvents(turns []HistoryTurn, threadID, deviceName string) []map[string]any {
	cleanTID := strings.TrimSpace(threadID)
	cleanDev := strings.TrimSpace(deviceName)
	if cleanTID == "" || cleanDev == "" || len(turns) == 0 {
		return nil
	}
	if turns[0].Role != "user" {
		return nil
	}

	var events []map[string]any
	pushEvent := func(kind, msgID string, data map[string]any) {
		rawData, _ := json.Marshal(data)
		seed := fmt.Sprintf("%d:%s:%s:%s", len(events), kind, msgID, string(rawData))
		events = append(events, map[string]any{
			"id":                     deterministicEventID("evt", cleanTID, seed),
			"type":                   kind,
			"session_id":             cleanTID,
			"message_id":             msgID,
			"thread_id":              nil,
			"root_group_id":          nil,
			"server_sequence_number": nil,
			"data":                   data,
		})
	}

	type pendingUse struct {
		modelToolName  string
		assistantMsgID string
	}
	pendingUses := make(map[string]pendingUse)

	for turnIdx, turn := range turns {
		if len(turn.Blocks) == 0 {
			return nil
		}
		if turnIdx > 0 && turns[turnIdx-1].Role == turn.Role {
			return nil
		}
		rawTurn, _ := json.Marshal(turn)
		turnMsgID := deterministicEventID("msg", cleanTID, fmt.Sprintf("%d:%s", turnIdx, string(rawTurn)))

		switch turn.Role {
		case "user":
			var toolResults []HistoryBlock
			var textParts []string
			for _, blk := range turn.Blocks {
				switch blk.Type {
				case "tool_use":
					return nil
				case "tool_result":
					if strings.TrimSpace(blk.ToolUseID) == "" {
						return nil
					}
					toolResults = append(toolResults, blk)
				case "text":
					if blk.Text != "" {
						textParts = append(textParts, blk.Text)
					}
				case "image":
					if strings.TrimSpace(blk.Text) != "" {
						textParts = append(textParts, blk.Text)
					} else {
						textParts = append(textParts, "[image]")
					}
				default:
					return nil
				}
			}

			if len(pendingUses) > 0 {
				if len(toolResults) == 0 {
					return nil
				}
				answered := make(map[string]struct{}, len(toolResults))
				for _, tr := range toolResults {
					tid := strings.TrimSpace(tr.ToolUseID)
					pend, exists := pendingUses[tid]
					if !exists {
						return nil
					}
					if _, dup := answered[tid]; dup {
						return nil
					}
					answered[tid] = struct{}{}
					resText := formatToolResultText(tr.Content, tr.HasImages, tr.HasDocuments)
					status := "success"
					if tr.IsError {
						status = "error"
					}
					pushEvent("tool_result", pend.assistantMsgID, map[string]any{
						"tool_use_id": tid,
						"tool_name":   pend.modelToolName,
						"result":      resText,
						"status":      status,
					})
					// Avoid 3x payload amplification on huge tool outputs while keeping projection valid.
					projText := resText
					if len(projText) > 8192 {
						cut := 8192
						for cut > 0 && (projText[cut]&0xc0) == 0x80 {
							cut--
						}
						projText = projText[:cut] + "\n...[truncated projection]..."
					}
					pushEvent("tool_result_projection", pend.assistantMsgID, map[string]any{
						"tool_use_id": tid,
						"tool_name":   pend.modelToolName,
						"result":      projText,
						"content":     []map[string]any{{"text": projText}},
						"status":      status,
					})
				}
				if len(answered) != len(pendingUses) {
					return nil
				}
				pendingUses = make(map[string]pendingUse)
				if extra := strings.TrimSpace(strings.Join(textParts, "\n")); extra != "" {
					pushEvent("message_user", turnMsgID, map[string]any{
						"content":     extra,
						"attachments": []any{},
					})
				}
			} else {
				if len(toolResults) > 0 {
					return nil
				}
				userText := strings.TrimSpace(strings.Join(textParts, "\n"))
				if userText == "" {
					return nil
				}
				pushEvent("message_user", turnMsgID, map[string]any{
					"content":     userText,
					"attachments": []any{},
				})
			}

		case "assistant":
			if len(pendingUses) > 0 {
				return nil
			}
			var textParts []string
			var toolUses []HistoryBlock
			for _, blk := range turn.Blocks {
				switch blk.Type {
				case "tool_result":
					return nil
				case "text":
					if blk.Text != "" {
						textParts = append(textParts, blk.Text)
					}
				case "image":
					if strings.TrimSpace(blk.Text) != "" {
						textParts = append(textParts, blk.Text)
					} else {
						textParts = append(textParts, "[image]")
					}
				case "tool_use":
					if strings.TrimSpace(blk.ID) == "" || strings.TrimSpace(blk.Name) == "" || blk.Input == nil {
						return nil
					}
					toolUses = append(toolUses, blk)
				default:
					return nil
				}
			}
			assistantText := stripLeadingThinkingBlocks(strings.Join(textParts, "\n"))
			if assistantText == "" && len(toolUses) == 0 {
				return nil
			}
			pushEvent("message_assistant_start", turnMsgID, map[string]any{})
			nextPending := make(map[string]pendingUse, len(toolUses))
			for _, tu := range toolUses {
				tid := strings.TrimSpace(tu.ID)
				if _, dup := nextPending[tid]; dup {
					return nil
				}
				modelToolName := ComputeModelToolName(cleanDev, strings.TrimSpace(tu.Name))
				nextPending[tid] = pendingUse{
					modelToolName:  modelToolName,
					assistantMsgID: turnMsgID,
				}
				pushEvent("tool_start", turnMsgID, map[string]any{
					"tool_use_id": tid,
					"tool_name":   modelToolName,
				})
				pushEvent("tool_arguments", turnMsgID, map[string]any{
					"tool_use_id": tid,
					"arguments":   tu.Input,
				})
			}
			pushEvent("message_assistant_complete", turnMsgID, map[string]any{
				"full_content": assistantText,
			})
			pendingUses = nextPending

		default:
			return nil
		}
	}

	if len(pendingUses) > 0 || len(events) == 0 {
		return nil
	}
	return events
}

package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// ValidateAndFilterToolCall enforces caller tool declarations, tool_choice constraints
// (none / tool / disable_parallel_tool_use), and JSON object validity (flagging duplicate keys).
func ValidateAndFilterToolCall(call ParsedToolCall, decls []ToolDecl, choice *ToolChoiceSpec, alreadyEmitted int) (ParsedToolCall, bool, string) {
	if choice != nil {
		switch strings.ToLower(strings.TrimSpace(choice.Type)) {
		case "none":
			return call, false, "tool_choice=none prohibits tool calls"
		}
		if choice.DisableParallelToolUse && alreadyEmitted >= 1 {
			return call, false, "disable_parallel_tool_use limits turn to 1 tool call"
		}
	}

	if len(decls) > 0 {
		canon, ok := ResolveToolName(decls, call.Name)
		if !ok {
			return call, false, "undeclared tool: " + call.Name
		}
		call.Name = canon
	}

	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "tool") && strings.TrimSpace(choice.Name) != "" {
		wantName := strings.TrimSpace(choice.Name)
		if canonWant, ok := ResolveToolName(decls, wantName); ok {
			wantName = canonWant
		}
		if !strings.EqualFold(strings.TrimSpace(call.Name), wantName) {
			return call, false, fmt.Sprintf("tool_choice=tool requires %q, got %q", wantName, call.Name)
		}
		call.Name = wantName
	}

	if len(call.InputJSON) == 0 {
		call.InputJSON = json.RawMessage(`{}`)
	} else if !json.Valid(call.InputJSON) {
		call.MalformedArgs = true
		return call, false, "invalid JSON in tool arguments"
	} else {
		trimmedJSON := bytes.TrimSpace(call.InputJSON)
		if len(trimmedJSON) == 0 || trimmedJSON[0] != '{' {
			call.MalformedArgs = true
			return call, false, "tool arguments must be a JSON object"
		}
		if err := validateJSONObjectNoDuplicateKeys(call.InputJSON); err != nil {
			call.MalformedArgs = true
			return call, false, "duplicate JSON keys in tool arguments"
		}
	}
	// Reject unrepairable garbage wrapped in {"raw_arguments": ...} unless the tool schema declares it.
	if call.MalformedArgs && isRawArgumentsFallback(call.Name, call.InputJSON, decls) {
		return call, false, "unrepairable malformed tool arguments"
	}
	// If upstream parser already marked arguments malformed (e.g. unrepairable truncation that fell back
	// to empty "{}"), reject calls whose declared schema requires parameters instead of emitting garbage {}.
	if call.MalformedArgs && hasMissingRequiredSchemaFields(call.Name, call.InputJSON, decls) {
		return call, false, "malformed tool arguments missing required parameters"
	}
	if call.MalformedArgs {
		return call, false, "malformed tool arguments"
	}
	return call, true, ""
}

func isRawArgumentsFallback(toolName string, inputJSON json.RawMessage, decls []ToolDecl) bool {
	var inp map[string]any
	if json.Unmarshal(inputJSON, &inp) != nil || len(inp) != 1 {
		return false
	}
	if _, hasRaw := inp["raw_arguments"]; !hasRaw {
		return false
	}
	props := schemaPropertySetForTool(toolName, decls)
	_, declared := props["raw_arguments"]
	return !declared
}

func schemaPropertySetForTool(toolName string, decls []ToolDecl) map[string]struct{} {
	var schemaRaw json.RawMessage
	trimmedName := strings.TrimSpace(toolName)
	for _, d := range decls {
		if strings.TrimSpace(d.Name) == trimmedName {
			schemaRaw = d.InputSchema
			break
		}
	}
	if len(schemaRaw) == 0 {
		for _, d := range decls {
			if strings.EqualFold(strings.TrimSpace(d.Name), trimmedName) {
				schemaRaw = d.InputSchema
				break
			}
		}
	}
	return extractSchemaTopLevelProps(schemaRaw)
}

func hasMissingRequiredSchemaFields(toolName string, inputJSON json.RawMessage, decls []ToolDecl) bool {
	var schemaRaw json.RawMessage
	trimmedName := strings.TrimSpace(toolName)
	for _, d := range decls {
		if strings.TrimSpace(d.Name) == trimmedName {
			schemaRaw = d.InputSchema
			break
		}
	}
	if len(schemaRaw) == 0 {
		for _, d := range decls {
			if strings.EqualFold(strings.TrimSpace(d.Name), trimmedName) {
				schemaRaw = d.InputSchema
				break
			}
		}
	}
	if len(schemaRaw) == 0 {
		return false
	}
	var schema struct {
		Required []string `json:"required"`
	}
	if json.Unmarshal(schemaRaw, &schema) != nil || len(schema.Required) == 0 {
		return false
	}
	var inp map[string]any
	if json.Unmarshal(inputJSON, &inp) != nil || inp == nil {
		return true
	}
	for _, reqKey := range schema.Required {
		if _, ok := inp[reqKey]; !ok {
			return true
		}
	}
	return false
}

// ValidateJSONObjectNoDuplicateKeys parses raw JSON with UseNumber() and rejects duplicate
// object keys at any nesting depth.
func ValidateJSONObjectNoDuplicateKeys(raw []byte) error {
	return validateJSONObjectNoDuplicateKeys(raw)
}

// ValidateJSONNoDuplicateKeys parses raw JSON (top-level object or array) with UseNumber()
// and rejects duplicate object keys at any nesting depth, plus trailing tokens.
func ValidateJSONNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return fmt.Errorf("expected top-level JSON object or array")
	}
	if delim == '{' {
		if err := checkJSONObjectTokens(dec); err != nil {
			return err
		}
	} else {
		if err := checkJSONArrayTokens(dec); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing tokens after JSON value")
	}
	return nil
}

func validateJSONObjectNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("expected top-level JSON object")
	}
	if err := checkJSONObjectTokens(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing tokens after JSON object")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return checkJSONObjectTokens(dec)
	case '[':
		return checkJSONArrayTokens(dec)
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func checkJSONObjectTokens(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("expected JSON object key string")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}
		if err := checkJSONValue(dec); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return fmt.Errorf("expected closing '}'")
	}
	return nil
}

func checkJSONArrayTokens(dec *json.Decoder) error {
	for dec.More() {
		if err := checkJSONValue(dec); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return fmt.Errorf("expected closing ']'")
	}
	return nil
}

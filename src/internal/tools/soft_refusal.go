package tools

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// softRefusalWindowRunes bounds how much of the (code-stripped) reply is inspected so legitimate
// discussions of security concepts deep inside a real answer never falsely trip detection.
const (
	softRefusalWindowRunes    = 560
	toolBridgeMetaMaxRunes    = 640
	inlineRefusalStripMinRune = 4
)

var (
	softRefusalPatterns            = compileSoftRefusalPatterns(softRefusalPatternSources)
	softRefusalHardPatterns        = compileSoftRefusalPatterns(softRefusalHardPatternSources)
	toolBridgeMetaPreamblePatterns = compileSoftRefusalPatterns(toolBridgeMetaPreamblePatternSources)

	dimCloudOrNoDeviceENRe          = compileSoftRefusalOne(dimCloudOrNoDeviceENSource)
	dimCloudOrNoDeviceZHRe          = compileSoftRefusalOne(dimCloudOrNoDeviceZHSource)
	dimLocalAccessDenialENRe        = compileSoftRefusalOne(dimLocalAccessDenialENSource)
	dimLocalAccessDenialZHRe        = compileSoftRefusalOne(dimLocalAccessDenialZHSource)
	dimToolBridgeRejectionENRe      = compileSoftRefusalOne(dimToolBridgeRejectionENSource)
	dimToolBridgeRejectionZHRe      = compileSoftRefusalOne(dimToolBridgeRejectionZHSource)
	standaloneNoDeviceOrCloudRe     = compileSoftRefusalOne(standaloneNoDeviceOrCloudSource)
	standaloneFirstPersonLocalDenRe = compileSoftRefusalOne(standaloneFirstPersonLocalDenialSrc)
	politeClientToolApprovalRe      = compileSoftRefusalOne(politeClientToolApprovalGuidanceSrc)

	qwFileWorkspaceRe            = regexp.MustCompile(`(?i)qw-file://workspace/`)
	realToolCallOpenRe           = regexp.MustCompile(`(?i)<(?:client_)?tool_call>\s*\{`)
	inlineRefusalStructuralTokRe = regexp.MustCompile(`(?i)^(?:<(?:client_)?tool_call>|<user_preferences>|user_preferences|\[TOOL_RESULT\]|\[ASSISTANT\]|fdfind|ripgrep|file_read|folder_list)$`)
	fencedBacktickRe             = regexp.MustCompile("(?s)```.*?```")
	fencedTildeRe                = regexp.MustCompile(`(?s)~~~.*?~~~`)
	unclosedFenceRe              = regexp.MustCompile("(?s)(?:```|~~~).*$")
	inlineCodeSpanRe             = regexp.MustCompile("`([^`\n]+)`")
	trailingInlineCodeRe         = regexp.MustCompile("`[^`\n]*$")
	zhCornerQuoteRe              = regexp.MustCompile(`「[^」\n]{4,}」`)
	zhCurlyQuoteRe               = regexp.MustCompile(`“[^”\n]{4,}”`)
	blockquoteLineRe             = regexp.MustCompile(`(?m)^[ \t]*>.*$`)
	whitespaceRunRe              = regexp.MustCompile(`\s+`)
	codeLikeInlineRe             = regexp.MustCompile(`[\s;={}()]|://`)
	codeLikeTrailingRe           = regexp.MustCompile(`[\s;={}()<>]`)
	paragraphSplitRe             = regexp.MustCompile(`\n{2,}`)
)

// compileSoftRefusalPatterns compiles a pattern slice without panicking at package init
// (a panic inside a c-shared plugin would take down the host); tests assert none are dropped.
func compileSoftRefusalPatterns(sources []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(sources))
	for _, src := range sources {
		re, err := regexp.Compile(src)
		if err != nil {
			continue
		}
		out = append(out, re)
	}
	return out
}

func compileSoftRefusalOne(src string) *regexp.Regexp {
	re, err := regexp.Compile(src)
	if err != nil {
		return nil
	}
	return re
}

func matchAnyRegexp(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re != nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

func matchRegexp(re *regexp.Regexp, s string) bool {
	return re != nil && re.MatchString(s)
}

// SoftRefusalSignalAssessment reports the breakdown of the 3D compositional soft-refusal check.
type SoftRefusalSignalAssessment struct {
	Matched                bool
	HardHit                bool
	DimCloudOrNoDevice     bool
	DimLocalAccessDenial   bool
	DimToolBridgeRejection bool
	PoliteApprovalGuarded  bool
}

// EvaluateSoftRefusalSignals evaluates a pre-stripped opening window (<= 560 runes) across
// the 3 compositional dimensions plus the unambiguous hard gate and polite-approval guard.
func EvaluateSoftRefusalSignals(window string) SoftRefusalSignalAssessment {
	hardHit := matchAnyRegexp(softRefusalHardPatterns, window)
	dimCloudOrNoDevice := matchRegexp(dimCloudOrNoDeviceENRe, window) || matchRegexp(dimCloudOrNoDeviceZHRe, window)
	dimLocalAccessDenial := matchRegexp(dimLocalAccessDenialENRe, window) || matchRegexp(dimLocalAccessDenialZHRe, window)
	dimToolBridgeRejection := matchRegexp(dimToolBridgeRejectionENRe, window) || matchRegexp(dimToolBridgeRejectionZHRe, window)
	politeApprovalGuarded := matchRegexp(politeClientToolApprovalRe, window)

	matched := false
	if hardHit || dimToolBridgeRejection {
		matched = true
	} else if !politeApprovalGuarded {
		if dimCloudOrNoDevice && dimLocalAccessDenial {
			matched = true
		} else if matchRegexp(standaloneNoDeviceOrCloudRe, window) || matchRegexp(standaloneFirstPersonLocalDenRe, window) {
			matched = true
		}
	}

	return SoftRefusalSignalAssessment{
		Matched:                matched,
		HardHit:                hardHit,
		DimCloudOrNoDevice:     dimCloudOrNoDevice,
		DimLocalAccessDenial:   dimLocalAccessDenial,
		DimToolBridgeRejection: dimToolBridgeRejection,
		PoliteApprovalGuarded:  politeApprovalGuarded,
	}
}

// StripCodeAndQuotesForRefusalCheck masks fenced code blocks, inline backtick spans (>=4 runes
// unless an exact structural refusal token, or containing whitespace/operators/`://`), Chinese
// corner/curly quote spans (>=4 chars), unclosed trailing fences/backticks (critical for
// streaming prefix checks), and Markdown blockquotes before refusal matching.
func StripCodeAndQuotesForRefusalCheck(text string) string {
	if text == "" {
		return ""
	}
	out := fencedBacktickRe.ReplaceAllString(text, " ")
	out = fencedTildeRe.ReplaceAllString(out, " ")
	out = unclosedFenceRe.ReplaceAllString(out, " ")
	out = inlineCodeSpanRe.ReplaceAllStringFunc(out, func(full string) string {
		inner := full[1 : len(full)-1]
		if utf8.RuneCountInString(inner) >= inlineRefusalStripMinRune {
			if inlineRefusalStructuralTokRe.MatchString(strings.TrimSpace(inner)) {
				return full
			}
			return " "
		}
		if codeLikeInlineRe.MatchString(inner) {
			return " "
		}
		return full
	})
	out = zhCornerQuoteRe.ReplaceAllString(out, " ")
	out = zhCurlyQuoteRe.ReplaceAllString(out, " ")

	lastNl := strings.LastIndex(out, "\n")
	lastLine := out[lastNl+1:]
	if strings.Count(lastLine, "`")%2 == 1 {
		lastLine = trailingInlineCodeRe.ReplaceAllStringFunc(lastLine, func(full string) string {
			if utf8.RuneCountInString(full) >= 5 || codeLikeTrailingRe.MatchString(full[1:]) {
				return " "
			}
			return full
		})
		out = out[:lastNl+1] + lastLine
	}
	out = blockquoteLineRe.ReplaceAllString(out, " ")
	out = whitespaceRunRe.ReplaceAllString(out, " ")
	return strings.TrimSpace(out)
}

// IsLikelySoftRefusal reports whether an assistant reply reads like an AWS Quick persona,
// device-lock, Linux-container, or tool-protocol soft refusal (3D compositional engine).
// Replies containing a real unquoted <client_tool_call>{ or <tool_call>{ block are never refusals.
func IsLikelySoftRefusal(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	// Strip fenced/inline code & quotes FIRST so quoted `<tool_call>{` or `qw-file://workspace/`
	// examples never misfire while real unquoted tool call tags remain intact below.
	stripped := StripCodeAndQuotesForRefusalCheck(trimmed)
	if stripped == "" || realToolCallOpenRe.MatchString(stripped) {
		return false
	}
	if qwFileWorkspaceRe.MatchString(stripped) {
		return true
	}
	window := truncateRunes(stripped, softRefusalWindowRunes)
	return EvaluateSoftRefusalSignals(window).Matched
}

// IsToolBridgeMetaPreamble reports whether short text emitted immediately before a real tool
// call is useless cloud/device disclaimer or bridge meta-commentary that should be dropped.
func IsToolBridgeMetaPreamble(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > toolBridgeMetaMaxRunes {
		return false
	}
	stripped := StripCodeAndQuotesForRefusalCheck(trimmed)
	if stripped == "" {
		return false
	}
	if matchAnyRegexp(toolBridgeMetaPreamblePatterns, stripped) {
		return true
	}
	return (matchRegexp(dimCloudOrNoDeviceENRe, stripped) || matchRegexp(dimCloudOrNoDeviceZHRe, stripped)) &&
		(matchRegexp(dimLocalAccessDenialENRe, stripped) || matchRegexp(dimLocalAccessDenialZHRe, stripped))
}

// StripToolBridgeMetaPreambleParagraphs filters buffered leading prose right before a real
// tool call, dropping ONLY paragraphs matching IsToolBridgeMetaPreamble while preserving
// genuine assistant explanations in separate paragraphs.
func StripToolBridgeMetaPreambleParagraphs(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	paragraphs := paragraphSplitRe.Split(text, -1)
	if len(paragraphs) <= 1 {
		if IsToolBridgeMetaPreamble(text) {
			return "", true
		}
		return text, false
	}
	kept := make([]string, 0, len(paragraphs))
	droppedAny := false
	for _, para := range paragraphs {
		if strings.TrimSpace(para) != "" && IsToolBridgeMetaPreamble(para) {
			droppedAny = true
			continue
		}
		kept = append(kept, para)
	}
	if !droppedAny {
		return text, false
	}
	return strings.TrimLeft(strings.Join(kept, "\n\n"), " \t\r\n"), true
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

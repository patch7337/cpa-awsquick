package claudestream

import (
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
)

// ProseFilter chains QuickArtifactCleaner -> AccountPIIRedactor -> UTF-8-safe
// StopSequence matching into a single reusable outbound text filter shared across
// XML and Native Outpost streaming pipelines.
type ProseFilter struct {
	cleaner        *quickclean.Cleaner
	piiRedactor    *quickclean.AccountPIIRedactor
	stopSequences  []string
	maxStopLen     int
	pendingTail    string
	stopHit        bool
	matchedStopSeq string
}

// NewProseFilter constructs a ProseFilter. cleaner and piiRedactor may be nil.
func NewProseFilter(cleaner *quickclean.Cleaner, piiRedactor *quickclean.AccountPIIRedactor, stopSequences []string) *ProseFilter {
	maxLen := 0
	for _, s := range stopSequences {
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}
	return &ProseFilter{
		cleaner:       cleaner,
		piiRedactor:   piiRedactor,
		stopSequences: stopSequences,
		maxStopLen:    maxLen,
	}
}

func (f *ProseFilter) StopHit() (bool, string) {
	if f == nil {
		return false, ""
	}
	return f.stopHit, f.matchedStopSeq
}

func (f *ProseFilter) PendingTail() string {
	if f == nil {
		return ""
	}
	return f.pendingTail
}

func (f *ProseFilter) CleanerStats() (strippedBlocks, rewrittenLinks int) {
	if f == nil || f.cleaner == nil {
		return 0, 0
	}
	st := f.cleaner.Stats()
	return st.StrippedBlocks, st.RewrittenLinks
}

func (f *ProseFilter) FeedThinking(raw string) string {
	if f == nil || raw == "" || f.piiRedactor == nil {
		return raw
	}
	return f.piiRedactor.FeedThinking(raw)
}

func (f *ProseFilter) FlushThinking() string {
	if f == nil || f.piiRedactor == nil {
		return ""
	}
	return f.piiRedactor.FlushThinking()
}

// FeedText cleans Quick UI tags, redacts pooled account PII, and enforces stop_sequences.
func (f *ProseFilter) FeedText(raw string) (ready string, stopHit bool, matchedSeq string) {
	if f == nil || raw == "" || f.stopHit {
		if f != nil && f.stopHit {
			return "", true, f.matchedStopSeq
		}
		return "", false, ""
	}
	txt := raw
	if f.cleaner != nil {
		txt = f.cleaner.Feed(txt)
	}
	if txt != "" && f.piiRedactor != nil {
		txt = f.piiRedactor.FeedText(txt)
	}
	return f.applyStopSequences(txt)
}

// FeedCleaned applies stop_sequences to already cleaned and PII-redacted text.
func (f *ProseFilter) FeedCleaned(cleaned string) (ready string, stopHit bool, matchedSeq string) {
	if f == nil || cleaned == "" || f.stopHit {
		if f != nil && f.stopHit {
			return "", true, f.matchedStopSeq
		}
		return "", false, ""
	}
	return f.applyStopSequences(cleaned)
}

// FlushSegment releases any buffered cleaner/PII tail ahead of a tool_use block.
func (f *ProseFilter) FlushSegment() (ready string, stopHit bool, matchedSeq string) {
	if f == nil || f.stopHit {
		if f != nil && f.stopHit {
			return "", true, f.matchedStopSeq
		}
		return "", false, ""
	}
	var out strings.Builder
	if f.cleaner != nil {
		if rem := f.cleaner.FlushSegment(); rem != "" {
			if f.piiRedactor != nil {
				rem = f.piiRedactor.FeedText(rem)
			}
			if rem != "" {
				r, hit, seq := f.applyStopSequences(rem)
				out.WriteString(r)
				if hit {
					return out.String(), true, seq
				}
			}
		}
	}
	if f.piiRedactor != nil {
		if rem := f.piiRedactor.FlushText(); rem != "" {
			r, hit, seq := f.applyStopSequences(rem)
			out.WriteString(r)
			if hit {
				return out.String(), true, seq
			}
		}
	}
	if f.pendingTail != "" {
		tail := f.pendingTail
		f.pendingTail = ""
		out.WriteString(tail)
	}
	return out.String(), false, ""
}

// FeedCleanAndRedact cleans Quick UI tags and redacts pooled account PII without applying
// stop_sequences, allowing callers such as native_stream to inspect leading text before
// committing stop-sequence matching via FeedCleaned.
func (f *ProseFilter) FeedCleanAndRedact(raw string) string {
	if f == nil || raw == "" || f.stopHit {
		return ""
	}
	txt := raw
	if f.cleaner != nil {
		txt = f.cleaner.Feed(txt)
	}
	if txt != "" && f.piiRedactor != nil {
		txt = f.piiRedactor.FeedText(txt)
	}
	return txt
}

// FlushSegmentCleanAndRedact releases any buffered cleaner/PII tail ahead of a tool_use
// block without flushing pending stop-sequence bytes.
func (f *ProseFilter) FlushSegmentCleanAndRedact() string {
	if f == nil || f.stopHit {
		return ""
	}
	var out strings.Builder
	if f.cleaner != nil {
		if rem := f.cleaner.FlushSegment(); rem != "" {
			if f.piiRedactor != nil {
				rem = f.piiRedactor.FeedText(rem)
			}
			out.WriteString(rem)
		}
	}
	if f.piiRedactor != nil {
		if rem := f.piiRedactor.FlushText(); rem != "" {
			out.WriteString(rem)
		}
	}
	return out.String()
}

// FlushPendingStopTail drains only the stop-sequence lookahead tail buffer.
func (f *ProseFilter) FlushPendingStopTail() string {
	if f == nil || f.stopHit || f.pendingTail == "" {
		return ""
	}
	tail := f.pendingTail
	f.pendingTail = ""
	return tail
}

// FlushCleanAndRedact drains remaining cleaner and PII redactor tail bytes at EOF without
// running stop_sequences or releasing pendingTail, so callers can inspect buffered text and
// run FeedCleaned exactly once.
func (f *ProseFilter) FlushCleanAndRedact() string {
	if f == nil || f.stopHit {
		if f != nil && f.stopHit {
			if f.cleaner != nil {
				_ = f.cleaner.Flush()
			}
			if f.piiRedactor != nil {
				_ = f.piiRedactor.FlushText()
			}
		}
		return ""
	}
	var out strings.Builder
	if f.cleaner != nil {
		if rem := f.cleaner.Flush(); rem != "" {
			if f.piiRedactor != nil {
				rem = f.piiRedactor.FeedText(rem)
			}
			out.WriteString(rem)
		}
	}
	if f.piiRedactor != nil {
		if rem := f.piiRedactor.FlushText(); rem != "" {
			out.WriteString(rem)
		}
	}
	return out.String()
}

// Flush drains all remaining cleaner, PII redactor, and stop-sequence tail bytes at EOF.
func (f *ProseFilter) Flush() (ready string, stopHit bool, matchedSeq string) {
	if f == nil {
		return "", false, ""
	}
	if f.stopHit {
		if f.cleaner != nil {
			_ = f.cleaner.Flush()
		}
		if f.piiRedactor != nil {
			_ = f.piiRedactor.FlushText()
		}
		return "", true, f.matchedStopSeq
	}
	var out strings.Builder
	if f.cleaner != nil {
		if rem := f.cleaner.Flush(); rem != "" {
			if f.piiRedactor != nil {
				rem = f.piiRedactor.FeedText(rem)
			}
			if rem != "" {
				r, hit, seq := f.applyStopSequences(rem)
				out.WriteString(r)
				if hit {
					return out.String(), true, seq
				}
			}
		}
	}
	if f.piiRedactor != nil {
		if rem := f.piiRedactor.FlushText(); rem != "" {
			r, hit, seq := f.applyStopSequences(rem)
			out.WriteString(r)
			if hit {
				return out.String(), true, seq
			}
		}
	}
	if f.pendingTail != "" {
		out.WriteString(f.pendingTail)
		f.pendingTail = ""
	}
	return out.String(), false, ""
}

func (f *ProseFilter) applyStopSequences(chunk string) (string, bool, string) {
	if chunk == "" || f.stopHit {
		return "", f.stopHit, f.matchedStopSeq
	}
	if len(f.stopSequences) == 0 || f.maxStopLen <= 0 {
		return chunk, false, ""
	}
	combined := f.pendingTail + chunk
	bestIdx := -1
	bestSeq := ""
	for _, seq := range f.stopSequences {
		if seq == "" {
			continue
		}
		if idx := strings.Index(combined, seq); idx >= 0 && (bestIdx < 0 || idx < bestIdx) {
			bestIdx = idx
			bestSeq = seq
		}
	}
	if bestIdx >= 0 {
		f.stopHit = true
		f.matchedStopSeq = bestSeq
		f.pendingTail = ""
		return combined[:bestIdx], true, bestSeq
	}
	hold := f.maxStopLen - 1
	if hold <= 0 {
		f.pendingTail = ""
		return combined, false, ""
	}
	if len(combined) <= hold {
		f.pendingTail = combined
		return "", false, ""
	}
	splitAt := len(combined) - hold
	for splitAt > 0 && (combined[splitAt]&0xc0) == 0x80 {
		splitAt--
	}
	f.pendingTail = combined[splitAt:]
	return combined[:splitAt], false, ""
}

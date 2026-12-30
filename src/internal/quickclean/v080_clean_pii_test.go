package quickclean

import (
	"strings"
	"testing"
)

func TestV080SplitUTF8FoldPIIRedactionAndJSXPreservation(t *testing.T) {
	// 1. Length-changing Unicode case fold (İ -> i + combining dot) + split UTF-8 byte boundary.
	r := NewAccountPIIRedactor(true, AccountIdentity{
		Email:        "user@example.com",
		AWSAccountID: "123456789012",
	})
	prefix := "İ" // 2 bytes in UTF-8, folds longer in lowercase
	full := prefix + " contact user@example.com acct=123456789012 end"
	var out strings.Builder
	// Feed byte-by-byte to stress split UTF-8 handling.
	for i := 0; i < len(full); i++ {
		out.WriteString(r.FeedText(full[i : i+1]))
	}
	out.WriteString(r.FlushText())
	res := out.String()
	if strings.Contains(res, "user@example.com") || strings.Contains(res, "123456789012") {
		t.Fatalf("PII leaked across split-UTF8/Unicode-fold boundary: %q", res)
	}
	if strings.ContainsRune(res, '\uFFFD') {
		t.Fatalf("split UTF-8 produced replacement char U+FFFD: %q", res)
	}

	// 2. PascalCase JSX tags preserved; unclosed lowercase generic <decision> degrades to literal prose.
	c := New()
	gotJSX := c.Feed("Before <Artifact>keep me</Artifact> and <decision>unclosed prose") + c.Flush()
	if !strings.Contains(gotJSX, "<Artifact>keep me</Artifact>") {
		t.Fatalf("expected PascalCase <Artifact> preserved, got %q", gotJSX)
	}
	if !strings.Contains(gotJSX, "<decision>unclosed prose") {
		t.Fatalf("expected unclosed lowercase <decision> degraded to literal prose, got %q", gotJSX)
	}
}

package quickclean

import (
	"strings"
	"testing"
)

func TestV091CleanerIndentedAndContainerFixes(t *testing.T) {
	decs := []string{
		"    <decisions><decision>keep</decision></decisions>\n",
		"> unclosed `\n> ```go\n> <decisions>keep</decisions>\n> ```\n",
	}
	for _, input := range decs {
		for _, chunk := range []int{1, 2, 3, 17, len(input)} {
			c := New()
			var out strings.Builder
			for i := 0; i < len(input); i += chunk {
				end := i + chunk
				if end > len(input) {
					end = len(input)
				}
				out.WriteString(c.Feed(input[i:end]))
			}
			out.WriteString(c.Flush())
			if out.String() != input {
				t.Fatalf("chunk=%d input=%q got=%q", chunk, input, out.String())
			}
		}
	}

	// FlushSegment must rewrite bare qw-file:// URI waiting for delimiter right before a tool call.
	c := New()
	got := c.Feed("See qw-file:///Users/dev/main.go")
	got += c.FlushSegment()
	if !strings.Contains(got, "`/Users/dev/main.go`") || strings.Contains(got, "qw-file://") {
		t.Fatalf("FlushSegment failed to rewrite bare qw-file URI: %q", got)
	}

	// Standalone '\r' progress-bar line ending must not be dropped.
	if gotCR := collapseToMaxTwoNewlines("\r"); gotCR != "\r" {
		t.Fatalf("collapseToMaxTwoNewlines(\\r) = %q, want \\r", gotCR)
	}
}

func TestV091PIIRedactorARNAndEmailBoundaries(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/demo-user"
	escapedARN := strings.ReplaceAll(arn, "/", `\/`)
	r := NewAccountPIIRedactor(true, AccountIdentity{
		Email:    "user@corp.example",
		ActorARN: arn,
		// Intentionally omit AWSAccountID so redactor derives 123456789012 from ActorARN.
	})

	if got := r.RedactString("acct=123456789012 arn=" + escapedARN); got != "acct=[REDACTED_ACCOUNT_ID] arn=[REDACTED_ARN]" {
		t.Fatalf("unexpected ARN/account redaction: %q", got)
	}
	if got := r.RedactString("prefix_user@corp.example"); got != "prefix_user@corp.example" {
		t.Fatalf("email boundary violated on prefixed string: %q", got)
	}
	if got := r.RedactString("Email: user@corp.example."); got != "Email: [REDACTED_EMAIL]." {
		t.Fatalf("sentence-ending email failed to redact: %q", got)
	}
}

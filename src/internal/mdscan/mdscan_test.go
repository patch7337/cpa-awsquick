package mdscan

import "testing"

func TestSplitCompleteUTF8(t *testing.T) {
	full := "你好world"
	// Cut inside the second 3-byte Chinese rune '好' (bytes 3..5).
	v, tail := SplitCompleteUTF8String(full[:4])
	if v != "你" || len(tail) != 1 || tail[0] != full[3] {
		t.Fatalf("cut 1/3: got (%q, %x), want (%q, %x)", v, tail, "你", full[3:4])
	}
	v, tail = SplitCompleteUTF8String(full[:5])
	if v != "你" || len(tail) != 2 {
		t.Fatalf("cut 2/3: got (%q, %x), want (%q, len=2)", v, tail, "你")
	}
	v, tail = SplitCompleteUTF8String(full[:6])
	if v != "你好" || tail != "" {
		t.Fatalf("complete rune: got (%q, %q)", v, tail)
	}
	// 4-byte emoji cut at 2/4.
	emoji := "a🚀b"
	vb, tb := SplitCompleteUTF8([]byte(emoji[:3]))
	if string(vb) != "a" || len(tb) != 2 {
		t.Fatalf("emoji cut 2/4: got (%q, %x)", vb, tb)
	}
}

func TestFoldLowerWithByteMapLengthChanging(t *testing.T) {
	// Turkish dotted capital I (İ = 2B -> i = 1B), German sharp S (ẞ = 3B -> ß = 2B), Kelvin (K = 3B -> k = 1B).
	orig := "İẞKΩa"
	lower, mapping := FoldLowerWithByteMap(orig)
	if lower != "ißkωa" {
		t.Fatalf("unexpected lower: %q", lower)
	}
	if len(mapping) != len(lower)+1 {
		t.Fatalf("mapping length %d != %d", len(mapping), len(lower)+1)
	}
	if mapping[0] != 0 || mapping[1] != 2 || mapping[len(lower)] != len(orig) {
		t.Fatalf("unexpected mapping offsets: %v (origLen=%d)", mapping, len(orig))
	}
}

func TestFenceTrackerNestedContainers(t *testing.T) {
	var tr FenceTracker
	lines := []string{
		"- > ```xml",
		"- > <client_tool_call>",
		"",
		"  >   {\"name\":\"Bash\"}",
		"- > ```",
		"outside prose",
	}
	want := []bool{true, true, true, true, true, false}
	for i, line := range lines {
		got := tr.FeedLine(line)
		if got != want[i] {
			t.Fatalf("line %d (%q): got %v want %v", i, line, got, want[i])
		}
	}
	if tr.Inside() {
		t.Fatalf("expected fence closed")
	}

	tr.FeedLine("1. - ~~~~markdown")
	if !tr.Inside() {
		t.Fatalf("expected ordered+unordered nested tilde fence open")
	}
	if suf := tr.CloseOpenFenceSuffix(); suf != "\n~~~~" {
		t.Fatalf("unexpected close suffix: %q", suf)
	}
	// Shorter tilde run must not close a 4-tilde fence.
	tr.FeedLine("~~~")
	if !tr.Inside() {
		t.Fatalf("3 tildes must not close 4-tilde fence")
	}
	tr.FeedLine("1. - ~~~~~")
	if tr.Inside() {
		t.Fatalf("5 tildes must close 4-tilde fence")
	}
}

func TestIsPartialContainerOrFencePrefixLongIndent(t *testing.T) {
	long := "> " + string(make([]byte, 48))
	b := []byte(long)
	for i := 2; i < len(b); i++ {
		b[i] = ' '
	}
	b = append(b, '`', '`')
	if !IsPartialContainerOrFencePrefix(b) {
		t.Fatalf("expected long blockquote prefix ending in `` to be detected as partial fence prefix")
	}
}

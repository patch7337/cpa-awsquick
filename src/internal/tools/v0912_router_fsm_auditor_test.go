package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
)

func mdscanContainerList4() mdscan.ContainerContext {
	return mdscan.UpdateContainerContext(mdscan.ContainerContext{}, []byte("1.  x"))
}

func v0912FeedAll(t *testing.T, decls []ToolDecl, doc string, step int) (string, []ParsedToolCall) {
	t.Helper()
	p := NewStreamParserForTools(decls)
	var txt strings.Builder
	var calls []ParsedToolCall
	collect := func(segs []StreamSegment, err error) {
		if err != nil {
			t.Fatalf("step=%d Feed/Flush err: %v", step, err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				txt.WriteString(s.Text)
			case SegmentToolCall:
				calls = append(calls, s.Call)
			}
		}
	}
	for i := 0; i < len(doc); i += step {
		end := i + step
		if end > len(doc) {
			end = len(doc)
		}
		collect(p.Feed(doc[i:end]))
	}
	flushed, _ := p.Flush()
	collect(flushed, nil)
	return txt.String(), calls
}

func TestV0912RouterFSMAuditorClosure(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "SaveDoc", InputSchema: json.RawMessage(`{"type":"object","required":["file_path"],"properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
	}

	// [Auditor 1 P1-1] Empty "{}" delta alongside concrete arguments MUST persist arguments.
	nr := NewNativeRouter(append(append([]ToolDecl(nil), decls...), ToolDecl{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)}))
	nr.SetHasAttachments(true)
	dec11a := nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p11-a","tool_name":"SaveDoc","progress":{"input_delta":"{}"},"arguments":{"file_path":"a.md","content":"hello"}}`))
	if dec11a.Action != ActionEmitCaller || !strings.Contains(string(dec11a.Call.InputJSON), "hello") {
		t.Fatalf("P1-1A expected concrete args preserved with empty delta on tool_start, got %+v", dec11a)
	}
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p11-b","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"p11-b","delta":"{}","arguments":{"file_path":"b.md","content":"world"}}`))
	dec11b := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"p11-b","tool_name":"SaveDoc","arguments":{}}`))
	if dec11b.Action != ActionEmitCaller || !strings.Contains(string(dec11b.Call.InputJSON), "world") {
		t.Fatalf("P1-1B expected concrete args preserved with empty delta on tool_arguments, got %+v", dec11b)
	}

	// [Auditor 1 P1-2A] Pure caller tool with malformed container must NOT receive security sentinel poison map.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p12-a","tool_name":"SaveDoc"}`))
	dec12a := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"p12-a","tool_name":"SaveDoc","arguments":"{broken"}`))
	if dec12a.Action != ActionEmitCaller || !dec12a.Call.MalformedArgs {
		t.Fatalf("P1-2A expected malformed caller call, got %+v", dec12a)
	}
	if _, okVal, _ := ValidateAndFilterToolCall(dec12a.Call, decls, nil, 0); okVal {
		t.Fatalf("P1-2A expected ValidateAndFilterToolCall to reject malformed SaveDoc call, got %+v", dec12a.Call)
	}
	if strings.Contains(string(dec12a.Call.InputJSON), `"tools":0`) {
		t.Fatalf("P1-2A leaked sentinel poison map into pure caller tool: %s", dec12a.Call.InputJSON)
	}

	// [Auditor 1 P1-2B] tool_complete carrying only "result"/"timestamp" MUST preserve buffered caller args.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p12-b","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"p12-b","delta":"{\"file_path\":\"c.md\",\"content\":\"ok\"}"}`))
	dec12b := nr.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"p12-b","tool_name":"SaveDoc","result":"done","timestamp":1700000000}`))
	if dec12b.Action != ActionEmitCaller || !strings.Contains(string(dec12b.Call.InputJSON), `"file_path":"c.md"`) || strings.Contains(string(dec12b.Call.InputJSON), `"result":"done"`) {
		t.Fatalf("P1-2B tool_complete result clobbered buffered caller args: %+v", dec12b)
	}

	// [Auditor 1 P1-3] tool_arguments_edited with delta or empty payload resets prior rawArgs/finalArgs/cloudIgnored.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p13-a","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"p13-a","delta":"{\"file_path\":\"stale.md\"}"}`))
	nr.HandleFrame("tool_arguments_edited", json.RawMessage(`{"tool_id":"p13-a","delta":"{\"file_path\":\"edited.md\"}"}`))
	dec13a := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"p13-a","tool_name":"SaveDoc","arguments":{}}`))
	if dec13a.Action != ActionEmitCaller || !strings.Contains(string(dec13a.Call.InputJSON), "edited.md") || strings.Contains(string(dec13a.Call.InputJSON), "stale.md") {
		t.Fatalf("P1-3A tool_arguments_edited delta failed to reset prior rawArgs: %+v", dec13a)
	}
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p13-b","tool_name":"file_read","arguments":{"path":"attached_files/doc.txt"}}`))
	nr.HandleFrame("tool_arguments_edited", json.RawMessage(`{"tool_id":"p13-b","tool_name":"file_read","delta":"{}"}`))
	dec13b := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"p13-b","tool_name":"file_read","arguments":{}}`))
	if dec13b.Action != ActionDenyLocal {
		t.Fatalf("P1-3B expected ActionDenyLocal after tool_arguments_edited cleared cloudIgnored attachment latch, got %+v", dec13b)
	}

	// [Auditor 1 P1-4] Reject <invoke/foo> and <tool_call/v2> in inline sibling scan and fenced XML blocks.
	inlineSlash := "`<client_tool_call>{\"name\":\"Ping\",\"input\":{}}</client_tool_call> <invoke/foo>`"
	for _, step := range []int{1, 7, len(inlineSlash)} {
		txt, calls := v0912FeedAll(t, decls, inlineSlash, step)
		if len(calls) != 0 || !strings.Contains(txt, "<invoke/foo>`") {
			t.Fatalf("P1-4A step=%d failed: calls=%+v txt=%q", step, calls, txt)
		}
	}
	if calls, ok := parseFencedXMLToolBlock("<tool_call/v2>{\"name\":\"Ping\",\"input\":{}}</tool_call>", decls); ok || len(calls) != 0 {
		t.Fatalf("P1-4B expected <tool_call/v2> rejected in fenced XML block, got ok=%v calls=%+v", ok, calls)
	}

	// [Auditor 1 P1-5] resetPhysLine synchronization after fenced JSON, fenced XML, bare-JSON,
	// and line-start XML tool calls when prior containerCtx is List(4).
	pFenceJSON := NewStreamParserForTools(decls)
	pFenceJSON.containerCtx = mdscanContainerList4()
	pFenceJSON.resetPhysLine(pFenceJSON.containerCtx)
	pFenceJSON.buf = []byte("```json\n{\"name\":\"Ping\",\"input\":{}}\n```\n")
	var fjOut []StreamSegment
	if done, _ := pFenceJSON.consumeFenceCandidate(&fjOut, 0, true); !done || len(fjOut) != 1 || fjOut[0].Kind != SegmentToolCall || pFenceJSON.physLinePriorCtx.HasContainer() {
		t.Fatalf("P1-5 fenced JSON failed: done=%v out=%+v physLinePriorCtx=%+v", done, fjOut, pFenceJSON.physLinePriorCtx)
	}

	pFenceXML := NewStreamParserForTools(decls)
	pFenceXML.containerCtx = mdscanContainerList4()
	pFenceXML.resetPhysLine(pFenceXML.containerCtx)
	pFenceXML.buf = []byte("```xml\n<client_tool_call>{\"name\":\"Ping\",\"input\":{}}</client_tool_call>\n```\n")
	var fxOut []StreamSegment
	if done, _ := pFenceXML.consumeFenceCandidate(&fxOut, 0, true); !done || len(fxOut) != 1 || fxOut[0].Kind != SegmentToolCall || pFenceXML.physLinePriorCtx.HasContainer() {
		t.Fatalf("P1-5 fenced XML failed: done=%v out=%+v physLinePriorCtx=%+v", done, fxOut, pFenceXML.physLinePriorCtx)
	}

	pBare := NewStreamParserForTools(decls)
	pBare.containerCtx = mdscanContainerList4()
	pBare.resetPhysLine(pBare.containerCtx)
	pBare.buf = []byte("{\"name\":\"Ping\",\"input\":{}}\n")
	var bareOut []StreamSegment
	if done, _ := pBare.consumeBareJSONCandidate(&bareOut, 0, true); !done || pBare.physLinePriorCtx.HasContainer() {
		t.Fatalf("P1-5 bare JSON failed: done=%v physLinePriorCtx=%+v", done, pBare.physLinePriorCtx)
	}

	pTag := NewStreamParserForTools(decls)
	pTag.containerCtx = mdscanContainerList4()
	pTag.resetPhysLine(pTag.containerCtx)
	pTag.atLineStart = true
	pTag.linePrefix.Reset()
	pTag.syncContainerOnToolTagLine()
	if pTag.physLinePriorCtx.HasContainer() {
		t.Fatalf("P1-5 syncContainerOnToolTagLine left stale physLinePriorCtx=%+v", pTag.physLinePriorCtx)
	}

	// [Auditor 1 P2-1] CloudToolAuditor fails closed on whitespace-only delta in tool_arguments_edited.
	aud := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	aud.AuditEvent("tool_start", "ws1", "file_read", json.RawMessage(`{"tool_id":"ws1","tool_name":"file_read","arguments":{"path":"attached_files/doc.txt"}}`))
	if v := aud.AuditEvent("tool_arguments_edited", "ws1", "file_read", json.RawMessage(`{"tool_id":"ws1","tool_name":"file_read","delta":"   "}`)); v != CloudToolAbortHijack {
		t.Fatalf("P2-1 expected CloudToolAbortHijack on whitespace-only tool_arguments_edited delta, got %v", v)
	}
}

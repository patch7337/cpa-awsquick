package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV090AccountEpochInvalidation(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	p.mu.Lock()
	ep1 := p.accountEpoch["acct-ep"]
	p.mu.Unlock()

	_ = p.DropAccountIdle("acct-ep")

	p.mu.Lock()
	ep2 := p.accountEpoch["acct-ep"]
	p.mu.Unlock()
	if ep2 <= ep1 {
		t.Fatalf("expected DropAccountIdle to bump accountEpoch: before=%d after=%d", ep1, ep2)
	}
}

func TestV090ChunkOriginEscapedJSONAndUnverifiedEviction(t *testing.T) {
	own := map[string]struct{}{"tid-real": {}}
	chunk0 := `{"type":"text_delta","payload":{"note":"hello \"quoted\"","thread_id":"tid-real","delta":"ok"}}`
	verified, foreign := ClassifyChunkOrigin(Frame{}, chunk0, own, "out-1", false)
	if !verified || foreign {
		t.Fatalf("expected escaped JSON prefix to verify own thread, got verified=%v foreign=%v", verified, foreign)
	}

	// Fill maxChunkAssemblies with 1 verified entry + (maxChunkAssemblies-1) unverified entries,
	// then insert one more unverified entry: the verified entry MUST survive eviction.
	asm := NewChunkAssembler()
	_, _, _, err, _ := asm.FeedWithOriginCheckDetailed(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"c-verified","chunk_index":0,"total_chunks":2,"data":"{\"thread_id\":\"tid-real\"}"}`),
	}, func(Frame, string) (bool, bool) {
		return true, false
	})
	if err != nil {
		t.Fatalf("seed verified chunk failed: %v", err)
	}
	for i := 0; i < maxChunkAssemblies; i++ {
		pl := fmt.Sprintf(`{"chunk_id":"c-unv-%d","chunk_index":0,"total_chunks":2,"data":"{\"delta\":\"x\"}"}`, i)
		_, _, _, err, _ := asm.FeedWithOriginCheckDetailed(Frame{
			Type:    "_chunked_frame",
			Payload: json.RawMessage(pl),
		}, func(Frame, string) (bool, bool) {
			return false, false
		})
		if err != nil {
			t.Fatalf("insert unverified chunk %d failed: %v", i, err)
		}
	}
	if !asm.HasPendingChunks() {
		t.Fatalf("expected verified chunk assembly to survive unverified overflow eviction")
	}
}

func TestV090FetchSafeExternalURLProxyAndRedirect(t *testing.T) {
	var (
		mu          sync.Mutex
		proxyHits   int
		seenTargets []string
	)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		mu.Lock()
		proxyHits++
		seenTargets = append(seenTargets, r.Host)
		mu.Unlock()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err := buf.Flush(); err != nil {
			return
		}
		innerReq, err := http.ReadRequest(bufio.NewReader(buf))
		if err != nil {
			return
		}
		switch {
		case strings.HasSuffix(innerReq.URL.Path, "/hop1"):
			_, _ = conn.Write([]byte("HTTP/1.1 302 Found\r\nLocation: http://1.1.1.1/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		case strings.HasSuffix(innerReq.URL.Path, "/hop2"):
			body := "\x89PNG\r\n\x1a\n"
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		default:
			_, _ = conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
	}))
	defer proxySrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	res, err := FetchSafeExternalURL(
		context.Background(),
		cfg,
		proxySrv.URL,
		"http://93.184.216.34/hop1",
		"image/png",
		1024,
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("FetchSafeExternalURL via proxy redirect failed: %v", err)
	}
	mu.Lock()
	hits := proxyHits
	targets := strings.Join(seenTargets, ",")
	mu.Unlock()
	if hits != 2 || targets != "93.184.216.34:80,1.1.1.1:80" || !strings.HasPrefix(string(res.Data), "\x89PNG") {
		t.Fatalf("unexpected proxy redirect result: hits=%d targets=%s data=%q", hits, targets, string(res.Data))
	}
}

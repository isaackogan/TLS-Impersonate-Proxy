package proxy_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

func TestFailedTunnelNeverDowngrades(t *testing.T) {
	h := newHarness(t, nil)
	hop := testutil.NewHop(t)
	var connects atomic.Int32
	hop.Reply(func(*http.Request) *testutil.HopReply {
		if connects.Add(1) == 1 {
			return &testutil.HopReply{Drop: true}
		}
		return nil
	})
	resp, _ := h.get(t, h.upstream.URL+"/downgrade", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
	if resp.StatusCode != http.StatusBadGateway || !strings.HasPrefix(resp.Header.Get("X-Tip-Error"), "tls: ") {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if n := len(hop.Requests()); n != 1 {
		t.Fatalf("the hop saw %d CONNECTs, want the one that failed", n)
	}
	for _, seen := range h.upstream.Requests() {
		t.Fatalf("the request reached the origin over %s after its tunnel died", seen.Proto)
	}
}

func TestHTTP1OnlyOriginUsesOneTunnel(t *testing.T) {
	h := newHarness(t, nil)
	hop := testutil.NewHop(t)
	origin := testutil.NewUpstreamHTTP1(t)
	resp, _ := h.get(t, origin.URL+"/h1", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
	if resp.StatusCode != http.StatusOK || origin.Last(t).Proto != "HTTP/1.1" {
		t.Fatalf("status %d proto %s", resp.StatusCode, origin.Last(t).Proto)
	}
	if n := len(hop.Requests()); n != 1 {
		t.Fatalf("the hop saw %d CONNECTs for one request to an HTTP/1.1 origin", n)
	}
}

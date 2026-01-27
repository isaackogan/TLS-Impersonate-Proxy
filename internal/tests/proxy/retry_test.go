package proxy_test

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/proxy"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

func retrying(n int) func(*proxy.Options) {
	return func(o *proxy.Options) { o.ConnectRetries = n }
}

func script(hop *testutil.Hop, replies ...*testutil.HopReply) {
	var n atomic.Int32
	hop.Reply(func(*http.Request) *testutil.HopReply {
		if i := int(n.Add(1)) - 1; i < len(replies) {
			return replies[i]
		}
		return nil
	})
}

func TestConnectionThatNeverCameUpIsTriedOnceMore(t *testing.T) {
	cases := []struct {
		name  string
		first *testutil.HopReply
	}{
		{"no answer to the connect", &testutil.HopReply{Stall: true}},
		{"a tunnel that dies after the hello", &testutil.HopReply{Drop: true}},
		{"a tunnel that stays silent", &testutil.HopReply{Silent: true}},
		{"a 503 from the hop", &testutil.HopReply{Status: 503, Header: http.Header{}, Body: "no exit"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithUpstream(t, impatient, retrying(1))
			hop := testutil.NewHop(t)
			script(hop, tc.first)
			resp, _ := h.get(t, h.upstream.URL+"/retry", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
			}
			if n := len(hop.Requests()); n != 2 {
				t.Fatalf("the hop saw %d CONNECTs, want the failed one and its retry", n)
			}
			if seen := h.upstream.Requests(); len(seen) != 1 || seen[0].Proto != "HTTP/2.0" {
				t.Fatalf("the origin saw %+v, want the request once, over HTTP/2", seen)
			}
		})
	}
}

func TestTwoFailuresAreAnErrorAfterTwoAttempts(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, retrying(1))
	hop := testutil.NewHop(t)
	script(hop, &testutil.HopReply{Stall: true}, &testutil.HopReply{Stall: true}, &testutil.HopReply{Stall: true})
	start := time.Now()
	resp, _ := h.get(t, h.upstream.URL+"/twice", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
	if resp.StatusCode != http.StatusGatewayTimeout || !strings.HasPrefix(resp.Header.Get("X-Tip-Error"), "timeout: proxy-connect: ") {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if n := len(hop.Requests()); n != 2 {
		t.Fatalf("the hop saw %d CONNECTs, want exactly two", n)
	}
	if took := time.Since(start); took < 2*cutoff || took > 2*time.Second {
		t.Fatalf("two cut attempts took %s, want about %s", took, 2*cutoff)
	}
}

func TestNoRetryWhenANewTunnelCouldNotHelp(t *testing.T) {
	t.Run("the hop refuses the credentials", func(t *testing.T) {
		h := newHarnessWithUpstream(t, impatient, retrying(1))
		hop := testutil.NewHop(t)
		script(hop, &testutil.HopReply{Status: 407, Header: http.Header{}, Body: "bad auth"})
		resp, _ := h.get(t, h.upstream.URL+"/refused", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Tip-Proxy-Status") != "407" || len(hop.Requests()) != 1 {
			t.Fatalf("status %d headers %v, hop saw %d", resp.StatusCode, resp.Header, len(hop.Requests()))
		}
	})
	t.Run("retries are turned off", func(t *testing.T) {
		h := newHarnessWithUpstream(t, impatient, retrying(0))
		hop := testutil.NewHop(t)
		script(hop, &testutil.HopReply{Stall: true})
		resp, _ := h.get(t, h.upstream.URL+"/off", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
		if resp.StatusCode != http.StatusGatewayTimeout || len(hop.Requests()) != 1 {
			t.Fatalf("status %d, hop saw %d", resp.StatusCode, len(hop.Requests()))
		}
	})
	t.Run("the request's own deadline has passed", func(t *testing.T) {
		h := newHarnessWithUpstream(t, impatient, retrying(1))
		hop := testutil.NewHop(t)
		script(hop, &testutil.HopReply{Stall: true})
		resp, _ := h.get(t, h.upstream.URL+"/deadline", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr, "X-Tip-Timeout", "80ms")
		if resp.StatusCode != http.StatusGatewayTimeout || len(hop.Requests()) != 1 {
			t.Fatalf("status %d, hop saw %d", resp.StatusCode, len(hop.Requests()))
		}
	})
	t.Run("the origin took the request and went quiet", func(t *testing.T) {
		quick := impersonate.Options{ResponseHeaderTimeout: 300 * time.Millisecond, ConnectTimeout: cutoff, TLSHandshakeTimeout: cutoff}
		h := newHarnessWithUpstream(t, quick, retrying(1))
		hop := testutil.NewHop(t)
		resp, _ := h.get(t, h.upstream.URL+"/quiet", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr, "X-Upstream-Delay", "1500ms")
		if resp.StatusCode != http.StatusGatewayTimeout || len(hop.Requests()) != 1 || len(h.upstream.Requests()) != 1 {
			t.Fatalf("status %d headers %v, hop saw %d, origin saw %d", resp.StatusCode, resp.Header, len(hop.Requests()), len(h.upstream.Requests()))
		}
	})
}

func TestRetriedRequestSendsItsBodyOnce(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, retrying(1))
	hop := testutil.NewHop(t)
	script(hop, &testutil.HopReply{Silent: true})
	req, _ := http.NewRequest("POST", h.upstream.URL+"/body", strings.NewReader("a=b&c=d"))
	req.Header.Set("X-Tip-Browser", "Chrome")
	req.Header.Set("X-Tip-Proxy", "http://"+hop.Addr)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	seen := h.upstream.Requests()
	if resp.StatusCode != http.StatusOK || len(seen) != 1 || string(seen[0].Body) != "a=b&c=d" {
		t.Fatalf("status %d, origin saw %d requests, body %q", resp.StatusCode, len(seen), seen)
	}
}

func TestDirectRequestIsRetriedTheSameWay(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, retrying(1))
	resp, _ := h.get(t, "https://127.0.0.1:1/unreachable", "X-Tip-Browser", "Chrome")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if attempts := strings.Count(h.logs.String(), `"msg":"upstream failed"`); attempts != 2 {
		t.Fatalf("logged %d failed attempts, want the first and its retry:\n%s", attempts, h.logs.String())
	}
}

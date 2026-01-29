package proxy_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

// Short enough to keep the tests quick, long enough that a healthy handshake fits it on a starved machine.
const cutoff = 500 * time.Millisecond

var impatient = impersonate.Options{ResponseHeaderTimeout: 5 * time.Second, ConnectTimeout: cutoff, TLSHandshakeTimeout: cutoff}

func TestStalledHopIsCutLongBeforeTheRequestDeadline(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	hop := testutil.NewHop(t)
	hop.Reply(func(*http.Request) *testutil.HopReply { return &testutil.HopReply{Stall: true} })
	start := time.Now()
	resp, _ := h.get(t, h.upstream.URL+"/stalled", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
	took := time.Since(start)
	if resp.StatusCode != http.StatusGatewayTimeout || !strings.HasPrefix(resp.Header.Get("X-Tip-Error"), "timeout: proxy-connect: ") {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if took < cutoff || took > 2*time.Second {
		t.Fatalf("answered after %s with a %s cutoff and a 5s request deadline", took, cutoff)
	}
}

func TestSilentTunnelIsCutLongBeforeTheRequestDeadline(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	hop := testutil.NewHop(t)
	hop.Reply(func(*http.Request) *testutil.HopReply { return &testutil.HopReply{Silent: true} })
	start := time.Now()
	resp, _ := h.get(t, h.upstream.URL+"/silent", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
	took := time.Since(start)
	if resp.StatusCode != http.StatusGatewayTimeout || !strings.HasPrefix(resp.Header.Get("X-Tip-Error"), "timeout: ") {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if took < cutoff/2 || took > 2*time.Second {
		t.Fatalf("answered after %s with a %s cutoff and a 5s request deadline", took, cutoff)
	}
}

func TestDirectHandshakeIsBoundedByBothCutoffsTogether(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	start := time.Now()
	resp, _ := h.get(t, "https://"+l.Addr().String()+"/mute", "X-Tip-Browser", "Chrome")
	took := time.Since(start)
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	if took < 2*cutoff || took > 3*time.Second {
		t.Fatalf("answered after %s; without a proxy the handshake gets %s", took, 2*cutoff)
	}
}

func TestSlowOriginIsNotCutByEitherCutoff(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	hop := testutil.NewHop(t)
	for _, via := range [][]string{nil, {"X-Tip-Proxy", "http://" + hop.Addr}} {
		headers := append([]string{"X-Tip-Browser", "Chrome", "X-Upstream-Delay", (2 * cutoff).String()}, via...)
		start := time.Now()
		resp, _ := h.get(t, h.upstream.URL+"/slow", headers...)
		if resp.StatusCode != http.StatusOK || time.Since(start) < 2*cutoff {
			t.Fatalf("via %v: status %d after %s, headers %v", via, resp.StatusCode, time.Since(start), resp.Header)
		}
	}
}

func TestSlowPlainOriginIsNotCutByTheHandshakeCutoff(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	hop := testutil.NewHop(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * cutoff)
		io.WriteString(w, `{"path":"`+r.URL.Path+`"}`)
	}))
	t.Cleanup(origin.Close)
	resp, echoed := h.get(t, origin.URL+"/plain", "X-Tip-Proxy", "http://"+hop.Addr)
	if resp.StatusCode != http.StatusOK || echoed["path"] != "/plain" {
		t.Fatalf("status %d headers %v: with no handshake to wait for, a slow answer is the request's own business", resp.StatusCode, resp.Header)
	}
}

func TestSlowBodyIsNotCutByEitherCutoff(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, nil)
	hop := testutil.NewHop(t)
	resp, echoed := h.get(t, h.upstream.URL+"/slowbody", "X-Tip-Browser", "Chrome", "X-Upstream-Body-Delay", (2 * cutoff).String(), "X-Tip-Proxy", "http://"+hop.Addr)
	if resp.StatusCode != http.StatusOK || echoed["path"] != "/slowbody" {
		t.Fatalf("status %d body %v", resp.StatusCode, echoed)
	}
}

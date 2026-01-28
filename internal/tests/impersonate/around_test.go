package impersonate_test

import (
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

func throughAHop(t *testing.T, browser string) (*testutil.DNS, *testutil.Sink, *testutil.Hop) {
	t.Helper()
	up, sink, hop := testutil.NewUpstream(t), testutil.NewSink(t), testutil.NewHop(t)
	dns := testutil.NewDNS(t, sink.Port)
	hop.Reply(func(*http.Request) *testutil.HopReply {
		return &testutil.HopReply{Target: up.Listener.Addr().String()}
	})
	c, err := impersonate.Build(spec(t, "X-Tip-Browser", browser, "X-Tip-Os", "macos", "X-Tip-Proxy", "http://"+hop.Addr, "X-Tip-Dns", dns.Addr), impersonate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	for range 3 {
		req, _ := http.NewRequest("GET", "https://origin.test/", nil)
		resp := do(t, c, req)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return dns, sink, hop
}

func TestAProxiedClientLeavesTheNameToItsProxy(t *testing.T) {
	for _, browser := range []string{"chrome", "firefox"} {
		dns, _, hop := throughAHop(t, browser)
		if names := dns.Names(); len(names) > 0 {
			t.Errorf("%s looked up %v itself", browser, names)
		}
		for _, r := range hop.Requests() {
			if r.Host != "origin.test:443" {
				t.Errorf("%s asked the hop for %s", browser, r.Host)
			}
		}
	}
}

func TestHttp3IsSpokenOnlyWhenForced(t *testing.T) {
	up, sink := testutil.NewUpstream(t), testutil.NewSink(t)
	dns := testutil.NewDNS(t, sink.Port)
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	c, err := impersonate.Build(spec(t, "X-Tip-Browser", "chrome", "X-Tip-Os", "macos", "X-Tip-Dns", dns.Addr), impersonate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 3 {
		req, _ := http.NewRequest("GET", "https://origin.test:"+port+"/", nil)
		resp, err := c.RoundTrip(req)
		if err != nil {
			t.Errorf("round trip: %v", err)
			break
		}
		if resp.Proto != "HTTP/2.0" {
			t.Errorf("proto %s", resp.Proto)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if n := sink.Datagrams(); n > 0 {
		t.Errorf("an advertisement alone made the client send %d QUIC datagrams", n)
	}
}

func TestAProxiedClientSendsNothingAroundItsProxy(t *testing.T) {
	for _, browser := range []string{"chrome", "firefox"} {
		_, sink, _ := throughAHop(t, browser)
		if n := sink.Datagrams(); n > 0 {
			t.Errorf("%s sent %d datagrams straight to the destination", browser, n)
		}
	}
}

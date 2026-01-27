package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

func requestLogs(t *testing.T, h *harness) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, raw := range strings.Split(h.logs.String(), "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(raw), &line) == nil && line["msg"] == "request" {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestResponsesNameTheProtocolSpoken(t *testing.T) {
	h := newHarness(t, nil)
	http1 := testutil.NewUpstreamHTTP1(t)
	cases := []struct {
		name    string
		url     string
		headers []string
		want    string
	}{
		{"an origin that speaks http/2", h.upstream.URL + "/proto", nil, "h2"},
		{"an origin that only speaks http/1.1", http1.URL + "/proto", nil, "http/1.1"},
		{"http/1.1 forced by the caller", h.upstream.URL + "/proto", []string{"X-Tip-ForceHttp", "1"}, "http/1.1"},
		{"an origin that sends the header itself", h.upstream.URL + "/xtip", nil, "h2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := h.get(t, tc.url, append([]string{"X-Tip-Browser", "Chrome"}, tc.headers...)...)
			if got := resp.Header.Values("X-Tip-Protocol"); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("X-Tip-Protocol %v, want %q", got, tc.want)
			}
			if got := resp.Header.Get("X-Tip-Attempts"); got != "" {
				t.Fatalf("X-Tip-Attempts %q after a single attempt", got)
			}
			if ev := h.obs.last(t); ev.Proto != tc.want || ev.Attempts != 1 {
				t.Fatalf("event %+v", ev)
			}
		})
	}
}

func TestAttemptsAreNamedOnceThereWasARetry(t *testing.T) {
	t.Run("recovered", func(t *testing.T) {
		h := newHarnessWithUpstream(t, impatient, retrying(1))
		hop := testutil.NewHop(t)
		script(hop, &testutil.HopReply{Stall: true})
		resp, _ := h.get(t, h.upstream.URL+"/again", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Tip-Attempts") != "2" || resp.Header.Get("X-Tip-Protocol") != "h2" {
			t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
		}
		dials, took, retries, failures := h.obs.connects()
		if !slices.Equal(dials, []string{"timeout", "answered"}) || took[0] < cutoff || !slices.Equal(retries, []bool{true}) || len(failures) != 0 {
			t.Fatalf("dials %v %v, retries %v, failed requests %v", dials, took, retries, failures)
		}
		if ev := h.obs.last(t); ev.Attempts != 2 || ev.Proto != "h2" || ev.ConnectTime <= 0 {
			t.Fatalf("event %+v", ev)
		}
	})
	t.Run("failed twice", func(t *testing.T) {
		h := newHarnessWithUpstream(t, impatient, retrying(1))
		hop := testutil.NewHop(t)
		script(hop, &testutil.HopReply{Stall: true}, &testutil.HopReply{Status: 503, Header: http.Header{}})
		resp, _ := h.get(t, h.upstream.URL+"/never", "X-Tip-Browser", "Chrome", "X-Tip-Proxy", "http://"+hop.Addr)
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Tip-Attempts") != "2" || resp.Header.Get("X-Tip-Protocol") != "" {
			t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
		}
		dials, _, retries, failures := h.obs.connects()
		if !slices.Equal(dials, []string{"timeout", "refused"}) || !slices.Equal(retries, []bool{false}) || len(failures) != 1 {
			t.Fatalf("dials %v, retries %v, failed requests %v", dials, retries, failures)
		}
		if ev := h.obs.last(t); ev.Attempts != 2 || ev.Proto != "" || ev.ConnectTime != 0 {
			t.Fatalf("event %+v", ev)
		}
	})
}

func TestRequestLogSaysProtocolAttemptsAndConnectTime(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, retrying(1))
	hop := testutil.NewHop(t)
	for range 2 {
		h.get(t, h.upstream.URL+"/logged", "X-Tip-Browser", "Chrome", "X-Tip-Os", "Windows", "X-Tip-Proxy", "http://"+hop.Addr)
		h.obs.last(t)
	}
	deadline := time.Now().Add(2 * time.Second)
	var lines []map[string]any
	for lines = requestLogs(t, h); len(lines) < 2 && time.Now().Before(deadline); lines = requestLogs(t, h) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(lines) != 2 {
		t.Fatalf("want two request lines, got %v", lines)
	}
	first, second := lines[0], lines[1]
	if first["proto"] != "h2" || first["attempts"] != float64(1) {
		t.Fatalf("first %v", first)
	}
	if _, timed := first["connect_ms"]; !timed {
		t.Fatalf("the request that opened the tunnel has no connect_ms: %v", first)
	}
	if _, timed := second["connect_ms"]; timed || len(hop.Requests()) != 1 {
		t.Fatalf("the request on the warm connection claims a connect time: %v, hop saw %d", second, len(hop.Requests()))
	}
}

func TestWebSocketThroughAStalledHopIsRetriedAndNamed(t *testing.T) {
	h := newHarnessWithUpstream(t, impatient, retrying(1))
	hop := testutil.NewHop(t)
	script(hop, &testutil.HopReply{Stall: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "wss" + strings.TrimPrefix(h.upstream.URL, "https") + "/ws"
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: h.client, HTTPHeader: http.Header{"X-Tip-Browser": {"Chrome"}, "X-Tip-Proxy": {"http://" + hop.Addr}}})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()
	if resp.Header.Get("X-Tip-Protocol") != "http/1.1" || resp.Header.Get("X-Tip-Attempts") != "2" || len(hop.Requests()) != 2 {
		t.Fatalf("headers %v, hop saw %d", resp.Header, len(hop.Requests()))
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte("after a retry")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := conn.Read(ctx); err != nil || string(data) != "after a retry" {
		t.Fatalf("echo %q err %v", data, err)
	}
}

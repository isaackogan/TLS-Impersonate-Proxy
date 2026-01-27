package metrics_test

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/isaackogan/tls-impersonate-proxy/internal/metrics"
)

func scrape(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

func TestCollectorsAndLabels(t *testing.T) {
	m, err := metrics.New(metrics.Options{
		Collectors: metrics.Collectors{Requests: true, Latency: false, Bandwidth: true, UpstreamErrors: true, ValidationErrors: true, Clients: true, Tunnels: true},
		Routes:     []metrics.Route{{Name: "room", Host: "www.example.com", Path: "/room/:room_id/*", Capture: []string{"room_id"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.RequestStarted()
	m.RequestFinished(metrics.Request{Host: "www.example.com", Method: "GET", Path: "/room/7/live", Browser: "chrome", Status: 200, Duration: 20 * time.Millisecond, BytesIn: 10, BytesOut: 300})
	m.RequestFinished(metrics.Request{Host: "other.example", Method: "POST", Status: 418})
	m.ValidationFailed("Browser")
	m.UpstreamError("other.example", "dial")
	m.TunnelOpened()
	m.CacheMiss()
	m.ClientBuilt("chrome", "windows")
	m.CacheHit()
	m.ClientEvicted()
	out := scrape(t, m)
	for _, want := range []string{
		`tip_requests_total{browser="chrome",host="www.example.com",method="GET",room_id="7",route="room",status="200"} 1`,
		`tip_requests_total{browser="",host="other.example",method="POST",room_id="",route="",status="418"} 1`,
		`tip_bandwidth_bytes_total{direction="out",host="www.example.com",room_id="7",route="room"} 300`,
		`tip_validation_errors_total{directive="Browser"} 1`,
		`tip_upstream_errors_total{host="other.example",kind="dial"} 1`,
		`tip_tunnels_total 1`,
		`tip_client_builds_total{browser="chrome",os="windows"} 1`,
		`tip_client_cache_hits_total 1`,
		`tip_client_evictions_total 1`,
		`tip_clients_active 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "tip_request_duration_seconds") {
		t.Error("latency collector should be disabled")
	}
	if got := m.Route("www.example.com", "/room/1/x"); got != "room" {
		t.Errorf("route %q", got)
	}
}

func TestConnectAndProtocolCollectors(t *testing.T) {
	feed := func(m *metrics.Metrics) string {
		m.ProxyConnected("answered", 20*time.Millisecond)
		m.ProxyConnected("timeout", 3*time.Second)
		m.ConnectRetried(true)
		m.ConnectRetried(false)
		m.RequestFinished(metrics.Request{Host: "a.example", Method: "GET", Status: 200, Proto: "h2"})
		m.RequestFinished(metrics.Request{Host: "a.example", Method: "GET", Status: 502})
		return scrape(t, m)
	}
	on, err := metrics.New(metrics.Options{Collectors: metrics.Collectors{Connect: true, Protocols: true}})
	if err != nil {
		t.Fatal(err)
	}
	out := feed(on)
	for _, want := range []string{
		`tip_proxy_connect_duration_seconds_count{result="answered"} 1`,
		`tip_proxy_connect_duration_seconds_count{result="timeout"} 1`,
		`tip_proxy_connect_duration_seconds_bucket{result="answered",le="0.025"} 1`,
		`tip_proxy_connect_duration_seconds_bucket{result="timeout",le="2"} 0`,
		`tip_proxy_connect_duration_seconds_bucket{result="timeout",le="3"} 1`,
		`tip_connect_retries_total{outcome="recovered"} 1`,
		`tip_connect_retries_total{outcome="failed"} 1`,
		`tip_responses_total{proto="h2"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, `tip_responses_total{proto=""}`) {
		t.Error("a request that got no response from the origin was counted under an empty protocol")
	}
	off, err := metrics.New(metrics.Options{Collectors: metrics.Collectors{Requests: true}})
	if err != nil {
		t.Fatal(err)
	}
	out = feed(off)
	for _, name := range []string{"tip_proxy_connect_duration_seconds", "tip_connect_retries_total", "tip_responses_total"} {
		if strings.Contains(out, name) {
			t.Errorf("%s is exported with its collector off", name)
		}
	}
}

func TestInflightReturnsToZeroAndPartialCollectors(t *testing.T) {
	m, err := metrics.New(metrics.Options{Collectors: metrics.Collectors{Requests: true, Bandwidth: false}})
	if err != nil {
		t.Fatal(err)
	}
	m.RequestStarted()
	m.RequestStarted()
	m.RequestFinished(metrics.Request{Host: "h", Method: "GET", Status: 200})
	m.RequestFinished(metrics.Request{Host: "h", Method: "GET", Status: 200})
	if out := scrape(t, m); !strings.Contains(out, "tip_requests_inflight 0") {
		t.Fatalf("inflight not back to zero:\n%s", out)
	}
	only, err := metrics.New(metrics.Options{Collectors: metrics.Collectors{Bandwidth: true}})
	if err != nil {
		t.Fatal(err)
	}
	only.RequestStarted()
	only.RequestFinished(metrics.Request{Host: "h", Method: "GET", Status: 200, BytesOut: 5})
	if out := scrape(t, only); !strings.Contains(out, `tip_bandwidth_bytes_total{direction="out",host="h",route=""} 5`) || strings.Contains(out, "tip_requests_total") {
		t.Fatalf("bandwidth-only registry:\n%s", out)
	}
}

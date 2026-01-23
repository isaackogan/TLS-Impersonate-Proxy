package metrics_test

import (
	"strings"
	"testing"

	"github.com/isaackogan/tls-impersonate-proxy/internal/metrics"
)

func TestMatcher(t *testing.T) {
	m, err := metrics.NewMatcher([]metrics.Route{
		{Name: "room", Host: "www.example.com", Path: "/room/:room_id/*", Capture: []string{"room_id"}},
		{Name: "profile", Host: "*.example.com", Path: "/@:handle"},
		{Name: "api", Host: "api.example", Path: "/v1/*", Capture: nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host, path, wantName, wantRoom string
	}{
		{"www.example.com", "/room/7421/live", "room", "7421"},
		{"WWW.EXAMPLE.COM", "/room/7421", "room", "7421"},
		{"m.example.com", "/@scout", "profile", ""},
		{"m.example.com", "/@scout/video", "", ""},
		{"example.com", "/@scout", "", ""},
		{"api.example", "/v1", "api", ""},
		{"api.example", "/v1/a/b", "api", ""},
		{"api.example", "/v2/a", "", ""},
		{"www.example.com", "/room//live", "", ""},
	}
	for _, tc := range cases {
		name, labels := m.Match(tc.host, tc.path)
		if name != tc.wantName || labels["room_id"] != tc.wantRoom {
			t.Errorf("%s%s: got %q %v", tc.host, tc.path, name, labels)
		}
	}
	if got := m.Captures(); len(got) != 1 || got[0] != "room_id" {
		t.Fatalf("captures %v", got)
	}
}

func TestMatcherRejectsBadRoutes(t *testing.T) {
	bad := [][]metrics.Route{
		{{Name: "a", Host: "h", Path: "/x/*/y"}},
		{{Name: "a", Host: "h", Path: "/x/:id", Capture: []string{"other"}}},
	}
	for _, routes := range bad {
		if _, err := metrics.NewMatcher(routes); err == nil {
			t.Errorf("expected error for %+v", routes)
		}
	}
}

func TestCapturesUnionAcrossRoutes(t *testing.T) {
	m, err := metrics.New(metrics.Options{
		Collectors: metrics.Collectors{Requests: true},
		Routes: []metrics.Route{
			{Name: "room", Host: "a.example", Path: "/room/:room_id", Capture: []string{"room_id"}},
			{Name: "user", Host: "b.example", Path: "/u/:user_id", Capture: []string{"user_id"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.RequestFinished(metrics.Request{Host: "a.example", Method: "GET", Path: "/room/1", Status: 200})
	m.RequestFinished(metrics.Request{Host: "b.example", Method: "GET", Path: "/u/9", Status: 200})
	out := scrape(t, m)
	for _, want := range []string{
		`route="room",status="200",user_id=""`,
		`room_id="",route="user",status="200",user_id="9"`,
		`room_id="1",route="room"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

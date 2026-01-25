package impersonate_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

func TestEveryMethodKeepsTheNavigationPreset(t *testing.T) {
	up := testutil.NewUpstream(t)
	c, err := impersonate.Build(spec(t, "X-Tip-Browser", "chrome"), impersonate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, method := range []string{"GET", "POST"} {
		req, _ := http.NewRequest(method, up.URL+"/preset", strings.NewReader("a=b"))
		do(t, c, req)
		seen := up.Last(t).Header
		if seen.Get("Sec-Fetch-Mode") != "navigate" || seen.Get("Sec-Fetch-Dest") != "document" {
			t.Fatalf("%s left the navigation preset: mode %q dest %q", method, seen.Get("Sec-Fetch-Mode"), seen.Get("Sec-Fetch-Dest"))
		}
	}
}

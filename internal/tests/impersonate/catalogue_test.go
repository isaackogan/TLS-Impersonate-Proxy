package impersonate_test

import (
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

var hex12 = regexp.MustCompile(`^[0-9a-f]{12}$`)

func TestCatalogueShape(t *testing.T) {
	c := impersonate.Profiles()
	if len(c.Profiles) != 15 || !hex12.MatchString(c.Revision) {
		t.Fatalf("profiles %d revision %q", len(c.Profiles), c.Revision)
	}
	seen := map[string]bool{}
	for _, p := range c.Profiles {
		if !hex12.MatchString(p.ID) || seen[p.ID] {
			t.Fatalf("bad or duplicate id %q", p.ID)
		}
		seen[p.ID] = true
		if p.Browser == "" || p.Os == "" || p.UserAgent == "" {
			t.Fatalf("incomplete profile %+v", p)
		}
		if (p.Os == "IOS") != (p.Fidelity == "low") {
			t.Fatalf("fidelity for %s/%s is %q", p.Browser, p.Os, p.Fidelity)
		}
		if (p.Os == "Android" || p.Os == "IOS") != p.Mobile {
			t.Fatalf("mobile flag for %s/%s is %v", p.Browser, p.Os, p.Mobile)
		}
		switch p.Browser {
		case "Firefox":
			if p.SecChUa != "" || p.SecChUaPlatform != "" {
				t.Fatalf("firefox has no client hints: %+v", p)
			}
		case "Edge":
			if !strings.Contains(p.SecChUa, `"Microsoft Edge"`) || !strings.Contains(p.UserAgent, "Edg") {
				t.Fatalf("edge identity %+v", p)
			}
		case "Chrome":
			if p.Os == "IOS" {
				if p.SecChUa != "" || p.SecChUaPlatform != "" || p.SecChUaMobile != "" {
					t.Fatalf("chrome on ios sends no client hints: %+v", p)
				}
				break
			}
			if !strings.Contains(p.SecChUa, `"Google Chrome"`) || p.SecChUaPlatform == "" || p.SecChUaMobile == "" {
				t.Fatalf("chrome hints %+v", p)
			}
		case "OkHttp":
			if !p.Exclusive || p.Os != "Android" || !p.Mobile || p.SecChUa != "" || !strings.Contains(p.UserAgent, "okhttp/3.12.4") {
				t.Fatalf("okhttp identity %+v", p)
			}
		}
		got, ok := impersonate.Lookup(strings.ToUpper(p.ID))
		if !ok || got.UserAgent != p.UserAgent {
			t.Fatalf("lookup of %s failed", p.ID)
		}
	}
	if impersonate.Profiles().Revision != c.Revision {
		t.Fatal("revision must be stable")
	}
	if _, ok := impersonate.Lookup("000000000000"); ok {
		t.Fatal("unknown id must not resolve")
	}
}

func TestProfileYieldsItsExactUserAgent(t *testing.T) {
	up := testutil.NewUpstream(t)
	for _, p := range impersonate.Profiles().Profiles {
		c, err := impersonate.Build(spec(t, "X-Tip-Browser", p.Browser, "X-Tip-Os", p.Os), impersonate.Options{})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", up.URL+"/catalogue", nil)
		do(t, c, req)
		seen := up.Last(t)
		c.Close()
		if seen.Header.Get("User-Agent") != p.UserAgent {
			t.Fatalf("%s/%s: wire ua %q, catalogue %q", p.Browser, p.Os, seen.Header.Get("User-Agent"), p.UserAgent)
		}
		if seen.Header.Get("Sec-Ch-Ua") != p.SecChUa {
			t.Fatalf("%s/%s: wire sec-ch-ua %q, catalogue %q", p.Browser, p.Os, seen.Header.Get("Sec-Ch-Ua"), p.SecChUa)
		}
	}
}

const printCatalogueEnv = "TIP_TEST_PRINT_CATALOGUE"

func catalogueLine() string {
	c := impersonate.Profiles()
	ids := make([]string, 0, len(c.Profiles))
	for _, p := range c.Profiles {
		ids = append(ids, p.Browser+"/"+p.Os+"="+p.ID)
	}
	return c.Revision + " " + strings.Join(ids, ",")
}

func TestCatalogueIsTheSameInEveryProcess(t *testing.T) {
	if os.Getenv(printCatalogueEnv) != "" {
		os.Stdout.WriteString("catalogue " + catalogueLine() + "\n")
		return
	}
	want := "catalogue " + catalogueLine()
	for replica := 0; replica < 4; replica++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCatalogueIsTheSameInEveryProcess$")
		cmd.Env = append(os.Environ(), printCatalogueEnv+"=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("replica %d: %v", replica, err)
		}
		got := ""
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "catalogue ") {
				got = line
			}
		}
		if got != want {
			t.Fatalf("replica %d serves another catalogue\n got %s\nwant %s", replica, got, want)
		}
	}
}

package testutil

import (
	"regexp"

	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
)

var major = regexp.MustCompile(`(?:Chrome|Firefox)/(\d+)`)

// ChromeVersion and FirefoxVersion are the major versions the profiles claim today, so no test names one.
func ChromeVersion() string  { return version("chrome") }
func FirefoxVersion() string { return version("firefox") }

func version(browser string) string {
	ua, _ := impersonate.UserAgent(browser, "windows")
	return major.FindStringSubmatch(ua)[1]
}

package impersonate

import (
	"context"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/enetx/surf"
)

type keepKey struct{}

type captureKey struct{}

type keep struct {
	original http.Header
	names    []string
}

// Capture collects what the transport did with a request: the header lines it wrote, in the order it wrote them,
// and whether a connection to the origin was obtained, which is what separates a dial timeout from a headers timeout.
type Capture struct {
	Headers   []string
	Connected atomic.Bool
	mu        sync.Mutex
}

func WithKeep(ctx context.Context, original http.Header, names []string) context.Context {
	return context.WithValue(ctx, keepKey{}, keep{original, names})
}

func WithCapture(ctx context.Context, c *Capture) context.Context {
	return context.WithValue(ctx, captureKey{}, c)
}

func (c *Capture) wrote(name string, values []string) {
	if strings.HasPrefix(name, ":") || strings.EqualFold(name, "Host") {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, value := range values {
		c.Headers = append(c.Headers, strings.ToLower(name)+": "+value)
	}
}

func kept(ctx context.Context) (keep, map[string]bool) {
	k, _ := ctx.Value(keepKey{}).(keep)
	names := map[string]bool{}
	for _, name := range k.names {
		names[textproto.CanonicalMIMEHeaderKey(name)] = true
	}
	return k, names
}

// own clears what the profile owns from the caller's request, so surf fills it for the protocol actually spoken.
func own(req *surf.Request) error {
	r := req.GetRequest()
	_, names := kept(r.Context())
	for _, name := range owned(r.Method) {
		if !names[name] {
			r.Header.Del(name)
		}
	}
	return nil
}

// finalize hands kept headers back as the caller sent them. A kept header the caller did not send stays present
// and empty, which is how surf is told not to supply the profile's value.
func finalize(req *surf.Request) error {
	r := req.GetRequest()
	k, names := kept(r.Context())
	for name := range names {
		r.Header[name] = append([]string{}, k.original.Values(name)...)
	}
	return nil
}

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/elazarl/goproxy"

	"github.com/isaackogan/tls-impersonate-proxy/internal/connect"
	"github.com/isaackogan/tls-impersonate-proxy/internal/directive"
	"github.com/isaackogan/tls-impersonate-proxy/internal/impersonate"
	"github.com/isaackogan/tls-impersonate-proxy/internal/logging"
)

type roundTripper struct {
	server *Server
	client Client
	state  *state
}

func (rt *roundTripper) RoundTrip(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
	s, st := rt.server, rt.state
	ctx, cancel := context.WithCancel(req.Context())
	timeout := s.opts.Timeout
	if t := st.directive.Timeout; t > 0 && (timeout == 0 || t < timeout) {
		timeout = t
	}
	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, cancel)
	}
	if st.original != nil {
		ctx = impersonate.WithKeep(ctx, st.original, st.directive.Keep)
	}
	discard := func() {}
	if req.Body != nil {
		body := &replayable{ReadCloser: countReads(req.Body, &st.bytesIn)}
		req.Body = body
		req.GetBody = body.replay
		discard = body.discard
	}
	resp, memo, err := rt.attempt(ctx, req)
	for err != nil && rt.retryable(ctx, err, memo) && rewind(req) {
		s.log.Warn("upstream failed", append(diagnose(err, st, memo).attrs(st), "attempt", st.attempts, "retrying", true)...)
		resp, memo, err = rt.attempt(ctx, req)
	}
	if timer != nil {
		timer.Stop()
	}
	if st.attempts > 1 {
		s.obs.ConnectRetried(err == nil)
	}
	if err != nil {
		cancel()
		discard()
		rt.client.Release()
		d := diagnose(err, st, memo)
		s.obs.UpstreamError(st.host, d.kind)
		s.log.Warn("upstream failed", append(d.attrs(st), "attempt", st.attempts, "retrying", false)...)
		resp = upstreamFailure(req, d, err)
		nameAttempts(resp.Header, st)
		s.finish(st, resp.StatusCode, 0)
		return resp, nil
	}
	st.proto = protocol(resp)
	st.connect, st.dialed = memo.Dialed()
	directive.Strip(resp.Header)
	resp.Header.Set("X-Tip-Protocol", st.proto)
	nameAttempts(resp.Header, st)
	s.logOutbound(st)
	var out atomic.Int64
	resp.Body = countReads(resp.Body, &out)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		negotiate(s.opts.Encoding, st.accept, resp)
	}
	status := resp.StatusCode
	resp.Body = onClose(resp.Body, func() {
		cancel()
		discard()
		rt.client.Release()
		s.finish(st, status, out.Load())
	})
	return resp, nil
}

func (rt *roundTripper) attempt(ctx context.Context, req *http.Request) (*http.Response, *connect.Memo, error) {
	st := rt.state
	st.attempts++
	st.capture = &impersonate.Capture{}
	ctx, memo := connect.WithMemo(impersonate.WithCapture(ctx, st.capture))
	resp, err := rt.client.RoundTrip(req.WithContext(ctx))
	if took, ok := memo.Dialed(); ok {
		rt.server.obs.ProxyConnected(dialResult(memo, err), took)
	}
	return resp, memo, err
}

func dialResult(memo *connect.Memo, err error) string {
	switch {
	case memo.Verdict() != nil:
		return "refused"
	case memo.Phase() == "":
		return "answered"
	case impersonate.Classify(err) == "timeout":
		return "timeout"
	}
	return "failed"
}

func protocol(resp *http.Response) string {
	switch resp.ProtoMajor {
	case 2:
		return "h2"
	case 3:
		return "h3"
	}
	return strings.ToLower(resp.Proto)
}

func nameAttempts(h http.Header, st *state) {
	if st.attempts > 1 {
		h.Set("X-Tip-Attempts", strconv.Itoa(st.attempts))
	}
}

// retryable is true only while nothing can have reached the origin: no connection to it was obtained. A failure a
// new tunnel cannot change is left alone: the hop refusing the request itself, or a certificate that does not verify.
func (rt *roundTripper) retryable(ctx context.Context, err error, memo *connect.Memo) bool {
	s, st := rt.server, rt.state
	if st.attempts > s.opts.ConnectRetries || st.capture.Connected.Load() || ctx.Err() != nil {
		return false
	}
	d := diagnose(err, st, memo)
	if d.verdict != nil && d.verdict.Status/100 == 4 {
		return false
	}
	return errorType(d, err) != "tls_certificate_error"
}

func rewind(req *http.Request) bool {
	if req.Body == nil {
		return true
	}
	body, err := req.GetBody()
	if err != nil {
		return false
	}
	req.Body = body
	return true
}

func (s *Server) logOutbound(st *state) {
	if !s.log.Enabled(context.Background(), slog.LevelDebug) || st.capture == nil {
		return
	}
	lines := make([]string, len(st.capture.Headers))
	for i, line := range st.capture.Headers {
		name, value, _ := strings.Cut(line, ": ")
		lines[i] = name + ": " + s.opts.Redact(name, value)
	}
	s.log.Debug("outbound request", "method", st.method, "scheme", st.scheme, "host", st.host, "path", st.path, "headers", lines)
}

func (s *Server) finish(st *state, status int, bytesOut int64) {
	defer s.active.Add(-1)
	route := s.obs.Route(st.host, st.path)
	ev := RequestEvent{
		Host:     st.host,
		Method:   st.method,
		Path:     st.path,
		Browser:  st.spec.Browser,
		Route:    route,
		Status:   status,
		Duration: time.Since(st.started),
		BytesIn:  st.bytesIn.Load(),
		BytesOut: bytesOut,
		Proto:    st.proto,
		Attempts: st.attempts,
	}
	if st.dialed {
		ev.ConnectTime = st.connect
	}
	s.obs.RequestFinished(ev)
	os := ""
	if len(st.directive.Os) > 0 {
		os = st.directive.Os[0]
	}
	attrs := []any{
		"method", ev.Method, "scheme", st.scheme, "host", ev.Host, "path", ev.Path, "status", status,
		"duration_ms", ev.Duration.Milliseconds(), "bytes_in", ev.BytesIn, "bytes_out", bytesOut,
		"browser", ev.Browser, "os", os, "route", route, "client_key", shortKey(st.spec.Key()),
		"proto", ev.Proto, "attempts", ev.Attempts,
	}
	if st.dialed {
		attrs = append(attrs, "connect_ms", ev.ConnectTime.Milliseconds())
	}
	s.log.Info("request", attrs...)
}

type diagnosis struct {
	kind      string
	message   string
	phase     connect.Phase
	verdict   *connect.Verdict
	connected bool
	nextHop   string
}

// diagnose names the failure. A hop error is the root cause even when surf wrapped it with a fallback attempt.
// A timeout the transport reported as its own is placed by the hop phase the memo saw under way, else by whether
// a connection to the origin had been obtained. The next hop is the upstream proxy when there is one.
func diagnose(err error, st *state, memo *connect.Memo) diagnosis {
	d := diagnosis{kind: impersonate.Classify(err), message: err.Error(), connected: st.capture.Connected.Load(), nextHop: st.host}
	if st.spec.Proxy != "" {
		if u, err := url.Parse(st.spec.Proxy); err == nil {
			d.nextHop = u.Host
		}
		if d.kind == "dial" {
			d.kind = "proxy"
		}
	}
	var hop *connect.Error
	switch {
	case errors.As(err, &hop):
		d.message, d.phase, d.verdict = hop.Error(), hop.Phase, hop.Verdict
	case d.kind != "timeout":
	case memo.Phase() != "":
		d.phase = memo.Phase()
		d.message = string(d.phase) + ": waiting for " + d.nextHop
	case d.connected:
		d.message = "waiting for response headers from " + st.host
	default:
		d.message = "connecting to " + st.host
	}
	d.message = logging.RedactUserinfo(d.message)
	return d
}

func (d diagnosis) attrs(st *state) []any {
	attrs := []any{"host", st.host, "path", st.path, "kind", d.kind, "error", d.message}
	if d.phase != "" {
		attrs = append(attrs, "phase", string(d.phase))
	}
	if d.verdict != nil {
		attrs = append(attrs, "proxy_status", d.verdict.Status)
	}
	return attrs
}

func shortKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:6])
}

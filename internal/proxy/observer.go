package proxy

import "time"

type RequestEvent struct {
	Host     string
	Method   string
	Path     string
	Browser  string
	Route    string
	Status   int
	Duration time.Duration
	BytesIn  int64
	BytesOut int64
	// Proto is what the origin was spoken to in: h2, http/1.1 or h3. Empty when no response came from it.
	Proto    string
	Attempts int
	// ConnectTime is how long the upstream proxy took to answer the CONNECT this response rode on; zero on a
	// connection that was already open, and without a proxy.
	ConnectTime time.Duration
}

type Observer interface {
	RequestStarted()
	RequestFinished(RequestEvent)
	ValidationFailed(directive string)
	UpstreamError(host, kind string)
	// ProxyConnected reports one settled dial of the upstream proxy: answered, refused, timeout or failed.
	ProxyConnected(result string, took time.Duration)
	// ConnectRetried reports a request that was tried again, and whether the retry got it through.
	ConnectRetried(recovered bool)
	TunnelOpened()
	Route(host, path string) string
}

type NopObserver struct{}

func (NopObserver) RequestStarted()                      {}
func (NopObserver) RequestFinished(RequestEvent)         {}
func (NopObserver) ValidationFailed(string)              {}
func (NopObserver) UpstreamError(string, string)         {}
func (NopObserver) ProxyConnected(string, time.Duration) {}
func (NopObserver) ConnectRetried(bool)                  {}
func (NopObserver) TunnelOpened()                        {}
func (NopObserver) Route(string, string) string          { return "" }

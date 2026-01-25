package impersonate

import (
	"fmt"
	"strings"
	"time"

	"github.com/enetx/http/http2"
	"github.com/enetx/surf/profiles"
)

type h2recorder struct{ parts []string }

func (r *h2recorder) add(name string, v any) profiles.H2Config {
	r.parts = append(r.parts, fmt.Sprintf("%s=%v", name, v))
	return r
}

func (r *h2recorder) String() string { return strings.Join(r.parts, ";") }

func (r *h2recorder) ReadIdleTimeout(v time.Duration) profiles.H2Config { return r.add("idle", v) }
func (r *h2recorder) PingTimeout(v time.Duration) profiles.H2Config     { return r.add("ping", v) }
func (r *h2recorder) WriteBufferSize(v int) profiles.H2Config           { return r.add("wbuf", v) }
func (r *h2recorder) HTTP1RequiredCache(v int) profiles.H2Config        { return r.add("h1cache", v) }
func (r *h2recorder) StreamReceiveWindow(v uint32) profiles.H2Config    { return r.add("srw", v) }
func (r *h2recorder) HeaderTableSize(v uint32) profiles.H2Config        { return r.add("hts", v) }
func (r *h2recorder) EnablePush(v uint32) profiles.H2Config             { return r.add("push", v) }
func (r *h2recorder) MaxConcurrentStreams(v uint32) profiles.H2Config   { return r.add("mcs", v) }
func (r *h2recorder) InitialWindowSize(v uint32) profiles.H2Config      { return r.add("iws", v) }
func (r *h2recorder) MaxFrameSize(v uint32) profiles.H2Config           { return r.add("mfs", v) }
func (r *h2recorder) MaxHeaderListSize(v uint32) profiles.H2Config      { return r.add("mhls", v) }
func (r *h2recorder) NoRFC7540Priorities(v uint32) profiles.H2Config    { return r.add("norfc", v) }
func (r *h2recorder) ConnectionFlow(v uint32) profiles.H2Config         { return r.add("flow", v) }
func (r *h2recorder) InitialStreamID(v uint32) profiles.H2Config        { return r.add("sid", v) }
func (r *h2recorder) ChainStreamDependencies(v bool) profiles.H2Config  { return r.add("chain", v) }

func (r *h2recorder) MaxEncoderHeaderTableSize(v uint32) profiles.H2Config {
	return r.add("ehts", v)
}

func (r *h2recorder) HealthCheckPayload(v *[8]byte) profiles.H2Config {
	if v == nil {
		return r.add("health", "random")
	}
	return r.add("health", *v)
}

func (r *h2recorder) PriorityParam(v http2.PriorityParam) profiles.H2Config {
	return r.add("prio", v)
}

func (r *h2recorder) PriorityFrames(v []http2.PriorityFrame) profiles.H2Config {
	return r.add("frames", v)
}

func (r *h2recorder) HpackHuffman(v http2.HPACKHuffmanMode) profiles.H2Config {
	return r.add("huffman", v)
}

func (r *h2recorder) HpackDeduplicateTableSizeUpdates(v bool) profiles.H2Config {
	return r.add("dedupe", v)
}

func (r *h2recorder) HpackNameReferencePolicy(v http2.HPACKNameReferencePolicy) profiles.H2Config {
	return r.add("nameref", v)
}

func (r *h2recorder) HpackRepresentation(name string, v http2.HPACKRepresentation) profiles.H2Config {
	return r.add("repr:"+name, v)
}

func (r *h2recorder) HpackDefaultRepresentation(v http2.HPACKRepresentation) profiles.H2Config {
	return r.add("repr", v)
}

func (r *h2recorder) RequestBodyPolicy(v func(http2.RequestBodyInfo) http2.RequestBodyOptions) profiles.H2Config {
	return r.add("bodypolicy", v != nil)
}

func (r *h2recorder) ConnectionClosePolicy(v func(http2.ConnectionCloseInfo) http2.ConnectionCloseOptions) profiles.H2Config {
	return r.add("closepolicy", v != nil)
}

func (r *h2recorder) ReceiveWindowUpdatePolicy(v func(http2.ReceiveWindowUpdateInfo) bool) profiles.H2Config {
	return r.add("windowpolicy", v != nil)
}

func (r *h2recorder) HpackPolicy(v func(string, string) http2.HPACKRepresentation) profiles.H2Config {
	return r.add("hpackpolicy", v != nil)
}

func (r *h2recorder) HpackIndexingLimit(v func(uint32) uint32) profiles.H2Config {
	return r.add("indexlimit", v != nil)
}

func (r *h2recorder) HeaderPriority(v func(http2.PriorityRequest) http2.PriorityParam) profiles.H2Config {
	return r.add("headerprio", v != nil)
}

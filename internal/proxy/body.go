package proxy

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

type closeHook struct {
	io.ReadCloser
	once sync.Once
	fn   func()
}

func (b *closeHook) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.fn)
	return err
}

type readWriteBody struct {
	io.ReadCloser
	io.Writer
}

func countReads(body io.ReadCloser, n *atomic.Int64) io.ReadCloser {
	return preserveWriter(body, &countingBody{ReadCloser: body, n: n})
}

func onClose(body io.ReadCloser, fn func()) io.ReadCloser {
	return preserveWriter(body, &closeHook{ReadCloser: body, fn: fn})
}

func preserveWriter(original, wrapped io.ReadCloser) io.ReadCloser {
	if w, ok := original.(io.Writer); ok {
		return &readWriteBody{ReadCloser: wrapped, Writer: w}
	}
	return wrapped
}

// replayable can be handed to the transport again for as long as none of it was read. A transport closes the
// body of an attempt that failed, so Close only reaches the real body once reading has begun; discard is for
// whoever ends the round trip.
type replayable struct {
	io.ReadCloser
	consumed atomic.Bool
	once     sync.Once
}

func (b *replayable) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.consumed.Store(true)
	}
	return n, err
}

func (b *replayable) Close() error {
	if b.consumed.Load() {
		b.discard()
	}
	return nil
}

func (b *replayable) discard() {
	b.once.Do(func() { b.ReadCloser.Close() })
}

func (b *replayable) replay() (io.ReadCloser, error) {
	if b.consumed.Load() {
		return nil, errBodyConsumed
	}
	return b, nil
}

var errBodyConsumed = errors.New("request body already streamed upstream")

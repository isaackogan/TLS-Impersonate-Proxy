package connect_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/isaackogan/tls-impersonate-proxy/internal/connect"
	"github.com/isaackogan/tls-impersonate-proxy/internal/tests/testutil"
)

// Short enough to keep the tests quick, long enough that a healthy exchange fits it on a starved machine.
const cutoff = 500 * time.Millisecond

func cutoffDialer(t *testing.T, hop *testutil.Hop, o connect.Options) *connect.Dialer {
	t.Helper()
	u, err := url.Parse("http://" + hop.Addr)
	if err != nil {
		t.Fatal(err)
	}
	d, err := connect.New(u, &net.Dialer{}, &tls.Config{InsecureSkipVerify: true}, o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestStalledHopIsCutAtTheConnectTimeout(t *testing.T) {
	hop := testutil.NewHop(t)
	hop.Reply(func(*http.Request) *testutil.HopReply { return &testutil.HopReply{Stall: true} })
	request, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx, memo := connect.WithMemo(request)
	start := time.Now()
	_, err := cutoffDialer(t, hop, connect.Options{ConnectTimeout: cutoff}).DialContext(ctx, "tcp", "example.invalid:443")
	took := time.Since(start)
	e := hopError(t, err)
	if e.Phase != connect.PhaseConnect || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%+v", e)
	}
	if took < cutoff || took > 2*time.Second {
		t.Fatalf("gave up after %s, want about %s", took, cutoff)
	}
	if request.Err() != nil {
		t.Fatal("the cutoff must not end the request's own deadline")
	}
	if dialed, ok := memo.Dialed(); !ok || dialed < cutoff {
		t.Fatalf("memo dialed %s %v", dialed, ok)
	}
}

func TestSlowButAnsweringHopIsNotCut(t *testing.T) {
	hop := testutil.NewHop(t)
	hop.Reply(func(*http.Request) *testutil.HopReply { return &testutil.HopReply{Delay: 50 * time.Millisecond} })
	ctx, memo := connect.WithMemo(context.Background())
	conn, err := cutoffDialer(t, hop, connect.Options{ConnectTimeout: cutoff}).DialContext(ctx, "tcp", echo(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange(t, conn, "ping", "ping")
	if dialed, ok := memo.Dialed(); !ok || dialed < 50*time.Millisecond || dialed > time.Second {
		t.Fatalf("memo dialed %s %v", dialed, ok)
	}
}

func TestNoDialMeansNothingWasTimed(t *testing.T) {
	_, memo := connect.WithMemo(context.Background())
	if dialed, ok := memo.Dialed(); ok || dialed != 0 {
		t.Fatalf("memo dialed %s %v before any dial", dialed, ok)
	}
}

func TestSilentTunnelIsGivenUpOn(t *testing.T) {
	hop := testutil.NewHop(t)
	hop.Reply(func(*http.Request) *testutil.HopReply { return &testutil.HopReply{Silent: true} })
	conn, err := cutoffDialer(t, hop, connect.Options{ConnectTimeout: time.Second, FirstByteTimeout: cutoff}).DialContext(connect.WithHandshake(context.Background()), "tcp", "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "hello")
	start := time.Now()
	_, err = conn.Read(make([]byte, 1))
	took := time.Since(start)
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("want a timeout, got %v", err)
	}
	if took < cutoff/2 || took > 2*time.Second {
		t.Fatalf("gave up after %s, want about %s", took, cutoff)
	}
}

func TestTunnelThatHasSpokenIsNeverCut(t *testing.T) {
	hop := testutil.NewHop(t)
	conn, err := cutoffDialer(t, hop, connect.Options{ConnectTimeout: time.Second, FirstByteTimeout: cutoff}).DialContext(connect.WithHandshake(context.Background()), "tcp", echo(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange(t, conn, "first", "first")
	conn.SetDeadline(time.Time{})
	time.Sleep(2 * cutoff)
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 4))
		done <- err
	}()
	time.Sleep(2 * cutoff)
	io.WriteString(conn, "late")
	if err := <-done; err != nil {
		t.Fatalf("a read that waited %s after the first byte failed: %v", 2*cutoff, err)
	}
}

func TestCallersOwnDeadlineStillApplies(t *testing.T) {
	hop := testutil.NewHop(t)
	conn, err := cutoffDialer(t, hop, connect.Options{FirstByteTimeout: time.Second}).DialContext(connect.WithHandshake(context.Background()), "tcp", echo(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	_, err = conn.Read(make([]byte, 1))
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("the caller's 50ms deadline should have fired first: %v after %s", err, time.Since(start))
	}
}

package testutil

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// DNS is a resolver on loopback that records every name it is asked for. It answers an A question with 127.0.0.1,
// an HTTPS question with a record that advertises HTTP/3 on the port it was given, and anything else with no records.
type DNS struct {
	Addr  string
	h3    uint16
	mu    sync.Mutex
	names []string
}

func NewDNS(t testing.TB, h3Port string) *DNS {
	t.Helper()
	conn := listenUDP(t)
	port, _ := strconv(h3Port)
	d := &DNS{Addr: conn.LocalAddr().String(), h3: uint16(port)}
	go d.serve(conn)
	return d
}

func (d *DNS) Names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.names...)
}

func (d *DNS) serve(conn net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		name, end, kind := question(buf[:n])
		if end == 0 {
			continue
		}
		d.mu.Lock()
		d.names = append(d.names, name)
		d.mu.Unlock()
		reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
		switch kind {
		case 1:
			reply[7] = 1
			reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
		case 65:
			reply[7] = 1
			reply = append(reply, 0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, 0, 16)
			reply = append(reply, 0, 1, 0, 0, 1, 0, 3, 2, 'h', '3', 0, 3, 0, 2, byte(d.h3>>8), byte(d.h3))
		}
		conn.WriteTo(reply, from)
	}
}

func question(m []byte) (string, int, uint16) {
	var labels []string
	i := 12
	for i < len(m) && m[i] != 0 {
		next := i + 1 + int(m[i])
		if next > len(m) {
			return "", 0, 0
		}
		labels = append(labels, string(m[i+1:next]))
		i = next
	}
	if i+5 > len(m) {
		return "", 0, 0
	}
	return strings.Join(labels, "."), i + 5, binary.BigEndian.Uint16(m[i+1:])
}

// Sink is a UDP port on loopback that counts the datagrams sent to it and never answers.
type Sink struct {
	Port  string
	count atomic.Int64
}

func NewSink(t testing.TB) *Sink {
	t.Helper()
	conn := listenUDP(t)
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	s := &Sink{Port: port}
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return
			}
			s.count.Add(1)
		}
	}()
	return s
}

func (s *Sink) Datagrams() int { return int(s.count.Load()) }

func listenUDP(t testing.TB) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

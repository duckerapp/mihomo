package outbound

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	ovpn "github.com/metacubex/mihomo/transport/openvpn"
)

// stalledPacketIO is a session socket on a network that is gone: nothing arrives, and only Close
// ends a read.
type stalledPacketIO struct {
	once   sync.Once
	closed chan struct{}
}

func (p *stalledPacketIO) ReadPacket() ([]byte, error) { <-p.closed; return nil, net.ErrClosed }
func (p *stalledPacketIO) WritePacket([]byte) error    { return nil }
func (p *stalledPacketIO) Close() error                { p.once.Do(func() { close(p.closed) }); return nil }
func (p *stalledPacketIO) LocalAddr() net.Addr         { return nil }
func (p *stalledPacketIO) RemoteAddr() net.Addr        { return nil }

// RebindOpenVPN must end a running session, wrapped as the parser wraps it, by closing its socket,
// and the next connection must start a new handshake with the server.
func TestRebindOpenVPNEndsSession(t *testing.T) {
	server, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			defer conn.Close()
		}
	}()

	o, err := NewOpenVPN(OpenVPNOption{
		Name: "openvpn", Server: "127.0.0.1", Port: server.Addr().(*net.TCPAddr).Port, Proto: "tcp",
		CA: testOpenVPNCA(t), Username: "user", Password: "pass", HandshakeTimeout: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	// A session as a handshake leaves it, on a socket that no longer carries anything.
	socket := &stalledPacketIO{closed: make(chan struct{})}
	client, err := ovpn.NewClient(o.config, socket)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := newIPStack(IPStackOption{Mode: ipStackAuto}, []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	_ = o.runLock.Acquire(context.Background(), 1)
	o.client, o.tunDevice, o.running = client, stack, true
	o.startPacketLoops()
	o.runLock.Release(1)

	time.Sleep(100 * time.Millisecond)
	select {
	case <-socket.closed:
		t.Fatal("the session ended on its own")
	default:
	}

	RebindOpenVPN(NewDirect(), &autoCloseProxyAdapter{ProxyAdapter: NewUdp443(o, Udp443Reject)})
	select {
	case <-socket.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the session socket was not closed")
	}
	if o.endSession() {
		t.Fatal("a session was left after the restart")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _ = o.run(ctx)
	select {
	case <-accepted:
	default:
		t.Fatal("the next connection did not start a new handshake")
	}
}

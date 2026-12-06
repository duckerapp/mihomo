package outbound

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	wgconn "github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"golang.org/x/crypto/curve25519"
)

// After RebindWireGuard a started outbound must complete a fresh handshake with a real peer from
// a new socket and keep receiving from it, and a closed outbound must leave the registry.
func TestRebindWireGuardRestartsSessionOnNewSocket(t *testing.T) {
	for _, awg := range []*AmneziaWGOption{nil, {Version: 3, JC: 3, JMin: 10, JMax: 50}} {
		t.Run(fmt.Sprintf("amnezia=%v", awg != nil), func(t *testing.T) { testRebindWireGuard(t, awg) })
	}
}

func ipcField(t *testing.T, d any, key string) string {
	s, err := d.(interface{ IpcGet() (string, error) }).IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}

func testRebindWireGuard(t *testing.T, awg *AmneziaWGOption) {
	keypair := func() (priv, pub [32]byte) {
		_, _ = rand.Read(priv[:])
		priv[0] &= 248
		priv[31] = (priv[31] & 127) | 64
		p, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
		copy(pub[:], p)
		return
	}
	serverPriv, serverPub := keypair()
	clientPriv, clientPub := keypair()

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	stack, err := newIPStack(IPStackOption{Mode: ipStackAuto}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	tunDevice, err := newWireguardDevice(stack)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(tunDevice, wgconn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""), 0)
	defer server.Close()
	// The server's keepalive gives the client something to receive after each handshake.
	err = server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.0.0.2/32\npersistent_keepalive_interval=1\n",
		hex.EncodeToString(serverPriv[:]), port, hex.EncodeToString(clientPub[:])))
	if err != nil {
		t.Fatal(err)
	}
	if err = tunDevice.Start(); err != nil {
		t.Fatal(err)
	}

	w, err := NewWireGuard(WireGuardOption{
		Name:                "rebind-test",
		Ip:                  "10.0.0.2",
		PrivateKey:          base64.StdEncoding.EncodeToString(clientPriv[:]),
		PersistentKeepalive: 1,
		AmneziaWGOption:     awg,
		WireGuardPeerOption: WireGuardPeerOption{
			Server:     "127.0.0.1",
			Port:       port,
			PublicKey:  base64.StdEncoding.EncodeToString(serverPub[:]),
			AllowedIPs: []string{"0.0.0.0/0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err = w.init(context.Background()); err != nil {
		t.Fatal(err)
	}

	waitFor := func(what string, ok func() bool) {
		deadline := time.Now().Add(8 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	handshake := func() string {
		return ipcField(t, w.device, "last_handshake_time_sec") + "." + ipcField(t, w.device, "last_handshake_time_nsec")
	}
	endpoint := func() string { return ipcField(t, server, "endpoint") }
	waitFor("the first handshake", func() bool { return handshake() != "0.0" && endpoint() != "" })
	firstHandshake, firstEndpoint := handshake(), endpoint()

	RebindWireGuard()

	waitFor("a fresh handshake", func() bool { return handshake() != firstHandshake })
	if endpoint() == firstEndpoint {
		t.Fatalf("the server still sees the old socket %s", firstEndpoint)
	}
	rx := ipcField(t, w.device, "rx_bytes")
	waitFor("traffic from the peer after the restart", func() bool { return ipcField(t, w.device, "rx_bytes") != rx })

	_ = w.Close()
	wireguardRegistry.Lock()
	_, left := wireguardRegistry.outbounds[w]
	wireguardRegistry.Unlock()
	if left {
		t.Fatal("closed outbound is still registered")
	}
}

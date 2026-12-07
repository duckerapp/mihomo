package outbound

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// The first packet written right after the lazy init must start a handshake. The engines drop
// packets for a peer that is not running yet, so init has to return with the device up.
func TestWireGuardFirstPacketAfterInit(t *testing.T) {
	for _, awg := range []*AmneziaWGOption{nil, {Version: 1, JC: 3, JMin: 10, JMax: 50}, {Version: 3, JC: 3, JMin: 10, JMax: 50}} {
		name := "wireguard"
		if awg != nil {
			name = fmt.Sprintf("amneziawg-v%d", awg.Version)
		}
		t.Run(name, func(t *testing.T) {
			for run := 0; run < 20; run++ {
				testWireGuardFirstPacket(t, awg)
			}
		})
	}
}

func testWireGuardFirstPacket(t *testing.T, awg *AmneziaWGOption) {
	key := func() string {
		var k [32]byte
		_, _ = rand.Read(k[:])
		return base64.StdEncoding.EncodeToString(k[:])
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	w, err := NewWireGuard(WireGuardOption{
		Name:            "init-test",
		Ip:              "10.0.0.2",
		PrivateKey:      key(),
		AmneziaWGOption: awg,
		WireGuardPeerOption: WireGuardPeerOption{
			Server:     "127.0.0.1",
			Port:       peer.LocalAddr().(*net.UDPAddr).Port,
			PublicKey:  key(),
			AllowedIPs: []string{"0.0.0.0/0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := w.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.53"), DstPort: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err = pc.WriteTo([]byte{0}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}); err != nil {
		t.Fatal(err)
	}
	// Any datagram (junk or initiation) means the write started a handshake; a retry comes after 5 s.
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err = peer.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatalf("the first packet after init started no handshake: %v", err)
	}
}

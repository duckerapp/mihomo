package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func testOpenVPNCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A start must give a silent remote only handshake-timeout, then try the next remote with its
// own port and proto, and come back to the first remote after the whole list failed.
func TestOpenVPNTriesRemotesInOrder(t *testing.T) {
	silent, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	accepted := make(chan time.Time, 4)
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			accepted <- time.Now()
			defer conn.Close()
		}
	}()
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	received := make(chan time.Time, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := second.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// P_CONTROL_HARD_RESET_CLIENT_V2 starts a handshake.
			if n > 0 && buf[0]>>3 == 7 {
				received <- time.Now()
			}
		}
	}()

	o, err := NewOpenVPN(OpenVPNOption{
		Name: "openvpn", Server: "127.0.0.1", Port: silent.Addr().(*net.TCPAddr).Port, Proto: "tcp",
		CA: testOpenVPNCA(t), Username: "user", Password: "pass", HandshakeTimeout: 1,
		Remotes: []OpenVPNRemoteOption{{Server: "127.0.0.1", Port: second.LocalAddr().(*net.UDPAddr).Port, Proto: "udp"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, _, err := o.run(ctx); err == nil {
		t.Fatal("a start without a server succeeded")
	}
	var first, next time.Time
	select {
	case first = <-accepted:
	default:
		t.Fatal("the first remote was not tried")
	}
	select {
	case next = <-received:
	default:
		t.Fatal("the second remote was not tried after the first failed")
	}
	if wait := next.Sub(first); wait < 900*time.Millisecond {
		t.Fatalf("the second remote was tried %v after the first, before its handshake-timeout", wait)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("two attempts of 1 s took %v", took)
	}
	if o.remote != 0 {
		t.Fatalf("after the whole list failed the next start begins at remote %d, want 0", o.remote)
	}

	// A start begins with the remote that worked last, as a success leaves o.remote on it.
	o.remote = 1
	if _, _, err := o.run(ctx); err == nil {
		t.Fatal("a start without a server succeeded")
	}
	next, first = <-received, <-accepted
	if !next.Before(first) {
		t.Fatal("the start did not begin with the remote that worked last")
	}
}

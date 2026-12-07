package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/metacubex/tls"
)

func rdn(pairs ...string) pkix.RelativeDistinguishedNameSET {
	var set pkix.RelativeDistinguishedNameSET
	for i := 0; i < len(pairs); i += 2 {
		var oid asn1.ObjectIdentifier
		for _, part := range splitOID(pairs[i]) {
			oid = append(oid, part)
		}
		set = append(set, pkix.AttributeTypeAndValue{Type: oid, Value: pairs[i+1]})
	}
	return set
}

func splitOID(s string) []int {
	var parts []int
	n := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			parts = append(parts, n)
			n = 0
			continue
		}
		n = n*10 + int(s[i]-'0')
	}
	return parts
}

func rawSubject(t *testing.T, rdns ...pkix.RelativeDistinguishedNameSET) []byte {
	t.Helper()
	raw, err := asn1.Marshal(pkix.RDNSequence(rdns))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Subjects of the OpenVPN 2.7.10 check (F-825): each expected string is what that OpenVPN printed for a
// certificate with the same subject and accepted as `verify-x509-name '…' subject`.
var x509NameCases = map[string]struct {
	rdns []pkix.RelativeDistinguishedNameSET
	want string
}{
	// A multi-valued RDN prints in DER order, so L before ST.
	"multi": {[]pkix.RelativeDistinguishedNameSET{rdn("2.5.4.6", "US"), rdn("2.5.4.8", "CA", "2.5.4.7", "SF"), rdn("2.5.4.10", "Org, Inc+x"), rdn("2.5.4.3", "srv")},
		"C=US, L=SF + ST=CA, O=Org, Inc+x, CN=srv"},
	"names": {[]pkix.RelativeDistinguishedNameSET{rdn("0.9.2342.19200300.100.1.25", "org"), rdn("0.9.2342.19200300.100.1.1", "u1"),
		rdn("1.2.840.113549.1.9.1", "a@b.c"), rdn("2.5.4.5", "7"), rdn("2.5.4.9", "Main"), rdn("2.5.4.17", "123"), rdn("2.5.4.12", "T"),
		rdn("2.5.4.13", "D"), rdn("2.5.4.15", "B"), rdn("2.5.4.41", "N"), rdn("2.5.4.42", "G"), rdn("2.5.4.4", "S"), rdn("2.5.4.43", "I"),
		rdn("2.5.4.44", "Q"), rdn("2.5.4.46", "dq"), rdn("2.5.4.65", "P"), rdn("2.5.4.97", "VAT"), rdn("2.5.4.11", "Unit"),
		rdn("1.2.3.4", "x"), rdn("2.5.4.3", "srv")},
		"DC=org, UID=u1, emailAddress=a@b.c, serialNumber=7, street=Main, postalCode=123, title=T, description=D, businessCategory=B, " +
			"name=N, GN=G, SN=S, initials=I, generationQualifier=Q, dnQualifier=dq, pseudonym=P, organizationIdentifier=VAT, OU=Unit, 1.2.3.4=x, CN=srv"},
	"chars": {[]pkix.RelativeDistinguishedNameSET{rdn("2.5.4.10", "a\\b\x01c\x7fd é ж #=\"<>;"), rdn("2.5.4.3", "-srv\tname")},
		`O=a\\b\01c\7Fd é ж #="<>;, CN=-srv\09name`},
	"twocn": {[]pkix.RelativeDistinguishedNameSET{rdn("2.5.4.3", "first"), rdn("2.5.4.3", "second\x02")},
		`CN=first, CN=second\02`},
}

func TestOpenVPNSubjectMatchesOpenVPN(t *testing.T) {
	for name, tc := range x509NameCases {
		got, err := openVPNSubject(rawSubject(t, tc.rdns...))
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, tc.want)
		}
	}
}

// selfSignedServer returns a server certificate with the given subject that is its own CA.
func selfSignedServer(t *testing.T, subject []byte) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		RawSubject:            subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The TLS check must refuse a server certificate from the CA whose name differs, with each
// verify-x509-name type giving the result OpenVPN 2.7.10 gave for the same certificate (F-825).
func TestVerifyX509NameInTLSCheck(t *testing.T) {
	chars, charsCA := selfSignedServer(t, rawSubject(t, x509NameCases["chars"].rdns...))
	twoCN, twoCNCA := selfSignedServer(t, rawSubject(t, x509NameCases["twocn"].rdns...))
	stranger, _ := selfSignedServer(t, rawSubject(t, x509NameCases["twocn"].rdns...))
	for _, tc := range []struct {
		name       string
		cert       *x509.Certificate
		ca         []byte
		value, typ string
		ok         bool
	}{
		{"no check", twoCN, twoCNCA, "", "", true},
		{"subject by default", chars, charsCA, x509NameCases["chars"].want, "", true},
		{"subject", chars, charsCA, x509NameCases["chars"].want, VerifyX509Subject, true},
		{"subject differs", chars, charsCA, "O=a, CN=-srv\\09name", VerifyX509Subject, false},
		{"subject is not a CN", twoCN, twoCNCA, "second_", VerifyX509Subject, false},
		{"name is the last CN, remapped", twoCN, twoCNCA, "second_", VerifyX509Name, true},
		{"name is not the first CN", twoCN, twoCNCA, "first", VerifyX509Name, false},
		{"name is whole", chars, charsCA, "-srv", VerifyX509Name, false},
		{"name-prefix", twoCN, twoCNCA, "sec", VerifyX509NamePrefix, true},
		{"name-prefix differs", twoCN, twoCNCA, "secX", VerifyX509NamePrefix, false},
		{"name-prefix remapped", chars, charsCA, "-srv_n", VerifyX509NamePrefix, true},
		{"another CA, same name", stranger, twoCNCA, "second_", VerifyX509Name, false},
	} {
		config := &ClientConfig{CA: tc.ca, VerifyX509Name: tc.value, VerifyX509Type: tc.typ}
		if err := config.prepareVerifyX509Name(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cfg, err := (&Client{config: config}).tlsConfig()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		err = cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert}})
		if (err == nil) != tc.ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", tc.name, err == nil, tc.ok, err)
		}
	}
}

func TestPrepareVerifyX509Name(t *testing.T) {
	for _, tc := range []struct{ value, typ, want string }{
		{"", "", ""},
		{"CN=srv", "", VerifyX509Subject},
		{"srv", VerifyX509NamePrefix, VerifyX509NamePrefix},
		{"", VerifyX509Name, "error"},
		{"srv", "Name", "error"},
	} {
		config := &ClientConfig{VerifyX509Name: tc.value, VerifyX509Type: tc.typ}
		got := "error"
		if err := config.prepareVerifyX509Name(); err == nil {
			got = config.VerifyX509Type
		}
		if got != tc.want {
			t.Errorf("%q %q: got %q, want %q", tc.value, tc.typ, got, tc.want)
		}
	}
}

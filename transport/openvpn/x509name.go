package openvpn

// ducker: OpenVPN's --verify-x509-name. Without it any server certificate issued by the CA is
// accepted, so a profile that pins the server's name would lose that check (D-671, F-825).
// OpenVPN checks only the server's own certificate (depth 0), after the CA chain: `subject`
// compares the subject as OpenSSL prints it for OpenVPN, `name` and `name-prefix` the last CN.

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

const (
	VerifyX509Subject    = "subject"
	VerifyX509Name       = "name"
	VerifyX509NamePrefix = "name-prefix"
)

func (c *ClientConfig) prepareVerifyX509Name() error {
	if c.VerifyX509Name == "" {
		if c.VerifyX509Type != "" {
			return errors.New("openvpn verify-x509-type needs verify-x509-name")
		}
		return nil
	}
	switch c.VerifyX509Type {
	case "":
		c.VerifyX509Type = VerifyX509Subject
	case VerifyX509Subject, VerifyX509Name, VerifyX509NamePrefix:
	default:
		return fmt.Errorf("unsupported openvpn verify-x509-type %q: only %s, %s and %s are supported", c.VerifyX509Type, VerifyX509Subject, VerifyX509Name, VerifyX509NamePrefix)
	}
	return nil
}

func (c *ClientConfig) verifyX509Name(cert *x509.Certificate) error {
	var ok bool
	switch c.VerifyX509Type {
	case "":
		return nil
	case VerifyX509Subject:
		subject, err := openVPNSubject(cert.RawSubject)
		ok = err == nil && subject == c.VerifyX509Name
	case VerifyX509Name:
		// Go keeps the last CN, as OpenVPN does.
		ok = remapName(cert.Subject.CommonName) == c.VerifyX509Name
	case VerifyX509NamePrefix:
		ok = strings.HasPrefix(remapName(cert.Subject.CommonName), c.VerifyX509Name)
	}
	if !ok {
		return errors.New("openvpn server certificate does not match verify-x509-name")
	}
	return nil
}

// remapName is OpenVPN's string_mod_remap_name: control bytes and DEL become '_'.
func remapName(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
}

// Short names OpenSSL prints for subject attributes; others print as a dotted OID.
var openSSLShortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L",
	"2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
	"2.5.4.13": "description", "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.41": "name",
	"2.5.4.42": "GN", "2.5.4.43": "initials", "2.5.4.44": "generationQualifier", "2.5.4.46": "dnQualifier",
	"2.5.4.65": "pseudonym", "2.5.4.97": "organizationIdentifier",
	"1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.25": "DC",
}

// openVPNSubject prints a certificate subject as OpenVPN's x509_get_subject does: OpenSSL's
// X509_NAME_print_ex with XN_FLAG_SEP_CPLUS_SPC, XN_FLAG_FN_SN, ASN1_STRFLGS_UTF8_CONVERT and
// ASN1_STRFLGS_ESC_CTRL, in certificate order. A value that is not a string fails the match.
func openVPNSubject(raw []byte) (string, error) {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &rdns); err != nil || len(rest) > 0 {
		return "", errors.New("parse certificate subject")
	}
	var b strings.Builder
	for i, rdn := range rdns {
		if i > 0 {
			b.WriteString(", ")
		}
		for j, atv := range rdn {
			if j > 0 {
				b.WriteString(" + ")
			}
			value, ok := atv.Value.(string)
			if !ok {
				return "", errors.New("certificate subject has a value that is not a string")
			}
			name := openSSLShortNames[atv.Type.String()]
			if name == "" {
				name = atv.Type.String()
			}
			b.WriteString(name)
			b.WriteByte('=')
			for k := 0; k < len(value); k++ {
				switch c := value[k]; {
				case c < 0x20 || c == 0x7f:
					fmt.Fprintf(&b, "\\%02X", c)
				case c == '\\':
					b.WriteString("\\\\")
				default:
					b.WriteByte(c)
				}
			}
		}
	}
	return b.String(), nil
}

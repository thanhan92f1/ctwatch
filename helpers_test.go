package ctwatch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"time"
)

// testCA is a throw-away certificate authority for generating test
// certificates; no real certificates are used in the tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Issuing CA", Organization: []string{"Example Test PKI"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// issue creates a leaf certificate and returns it parsed.
func (ca *testCA) issue(t testing.TB, serial int64, cn string, names []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// x509Leaf encodes a MerkleTreeLeaf with an x509_entry.
func x509Leaf(ts time.Time, der []byte) []byte {
	return merkleLeaf(ts, 0, append(uint24(len(der)), der...))
}

// precertLeaf encodes a MerkleTreeLeaf with a precert_entry.
func precertLeaf(ts time.Time, tbs []byte) []byte {
	body := make([]byte, 32) // issuer_key_hash
	body = append(body, uint24(len(tbs))...)
	body = append(body, tbs...)
	return merkleLeaf(ts, 1, body)
}

func merkleLeaf(ts time.Time, entryType uint16, body []byte) []byte {
	out := []byte{0, 0} // version v1, leaf type timestamped_entry
	out = binary.BigEndian.AppendUint64(out, uint64(ts.UnixMilli()))
	out = binary.BigEndian.AppendUint16(out, entryType)
	out = append(out, body...)
	return append(out, 0, 0) // no extensions
}

func uint24(n int) []byte {
	return []byte{byte(n >> 16), byte(n >> 8), byte(n)}
}

package lpcanary_test

// testpki_test.go — in-memory test PKI helpers for lpcanary tests.
//
// Generates fixture certs fresh per test run — no PEM files checked in.
// Modelled after lpmtls/testpki_test.go.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is an in-memory certificate authority.
type testCA struct {
	cert    *x509.Certificate
	certDER []byte
	key     *ecdsa.PrivateKey
}

// newTestCA creates a fresh self-signed CA.
func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("newTestCA: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("newTestCA: create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("newTestCA: parse: %v", err)
	}
	return &testCA{cert: cert, certDER: der, key: key}
}

// bundlePEM returns the CA cert PEM.
func (ca *testCA) bundlePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certDER})
}

// leafOpts configures a leaf cert.
type leafOpts struct {
	notBefore   time.Time
	notAfter    time.Time
	spiffeURIs  []string
	extKeyUsage []x509.ExtKeyUsage
}

// signLeaf signs a leaf cert with the given options.
func (ca *testCA) signLeaf(t *testing.T, opts leafOpts) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("signLeaf: %v", err)
	}
	var uris []*url.URL
	for _, s := range opts.spiffeURIs {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatalf("signLeaf: parse URI %q: %v", s, err)
		}
		uris = append(uris, u)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	eku := opts.extKeyUsage
	if eku == nil {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    opts.notBefore,
		NotAfter:     opts.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		URIs:         uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("signLeaf: create cert: %v", err)
	}
	return der
}

// derToPEM wraps a DER cert in a PEM block.
func derToPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// writePEM writes PEM bytes to a temp file and returns the path.
func writePEM(t *testing.T, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writePEM: %v", err)
	}
	return path
}

// makeValidLeafDER returns a standard SPIFFE leaf with both EKUs, signed by ca.
func makeValidLeafDER(t *testing.T, ca *testCA) []byte {
	t.Helper()
	return ca.signLeaf(t, leafOpts{
		notBefore:  time.Now().Add(-time.Minute),
		notAfter:   time.Now().Add(24 * time.Hour),
		spiffeURIs: []string{"spiffe://test.example/svc/canary"},
	})
}

// makeExpiredLeafDER returns an expired leaf.
func makeExpiredLeafDER(t *testing.T, ca *testCA) []byte {
	t.Helper()
	return ca.signLeaf(t, leafOpts{
		notBefore:  time.Now().Add(-2 * time.Hour),
		notAfter:   time.Now().Add(-time.Hour),
		spiffeURIs: []string{"spiffe://test.example/svc/expired"},
	})
}

// makeExpiringSoonLeafDER returns a leaf that expires within 12h.
func makeExpiringSoonLeafDER(t *testing.T, ca *testCA) []byte {
	t.Helper()
	return ca.signLeaf(t, leafOpts{
		notBefore:  time.Now().Add(-time.Minute),
		notAfter:   time.Now().Add(6 * time.Hour), // inside a 12h warn window
		spiffeURIs: []string{"spiffe://test.example/svc/soon"},
	})
}

// makeNoSPIFFELeafDER returns a leaf with no URI SANs.
func makeNoSPIFFELeafDER(t *testing.T, ca *testCA) []byte {
	t.Helper()
	return ca.signLeaf(t, leafOpts{
		notBefore:   time.Now().Add(-time.Minute),
		notAfter:    time.Now().Add(24 * time.Hour),
		spiffeURIs:  nil,
	})
}

// makeClientOnlyLeafDER returns a leaf with ONLY ClientAuth EKU.
func makeClientOnlyLeafDER(t *testing.T, ca *testCA) []byte {
	t.Helper()
	return ca.signLeaf(t, leafOpts{
		notBefore:   time.Now().Add(-time.Minute),
		notAfter:    time.Now().Add(24 * time.Hour),
		spiffeURIs:  []string{"spiffe://test.example/svc/client-only"},
		extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

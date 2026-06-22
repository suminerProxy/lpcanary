package lpcanary_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/suminerProxy/lpcanary"
)

// pemSource returns a CertSource that serves the given PEM bytes in-process.
func pemSource(pemBytes []byte) lpcanary.CertSource {
	return func() ([]*x509.Certificate, error) {
		var certs []*x509.Certificate
		rest := pemBytes
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}
			certs = append(certs, cert)
		}
		return certs, nil
	}
}

// --- CertExpiryCheck ---

func TestCertExpiryCheck_ValidCert_OK(t *testing.T) {
	ca := newTestCA(t)
	der := makeValidLeafDER(t, ca)
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertExpiryCheck("expiry-valid", src, 12*time.Hour)
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("valid cert: expected OK=true, got OK=false, detail=%q, err=%v", result.Detail, result.Err)
	}
}

func TestCertExpiryCheck_ExpiredCert_Critical(t *testing.T) {
	ca := newTestCA(t)
	der := makeExpiredLeafDER(t, ca)
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertExpiryCheck("expiry-expired", src, 12*time.Hour)
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("expired cert: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("expired cert: expected Critical severity, got %v", result.Severity)
	}
}

func TestCertExpiryCheck_ExpiringSoon_Warn(t *testing.T) {
	ca := newTestCA(t)
	der := makeExpiringSoonLeafDER(t, ca) // expires in 6h, warn window 12h
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertExpiryCheck("expiry-soon", src, 12*time.Hour)
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("expiring-soon cert: expected OK=false")
	}
	if result.Severity != lpcanary.Warn {
		t.Errorf("expiring-soon cert: expected Warn severity, got %v", result.Severity)
	}
}

// --- CertSPIFFECheck ---

func TestCertSPIFFECheck_ValidSPIFFE_OK(t *testing.T) {
	ca := newTestCA(t)
	der := makeValidLeafDER(t, ca)
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertSPIFFECheck("spiffe-valid", src)
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("valid SPIFFE cert: expected OK=true, got %v / %v", result.Severity, result.Detail)
	}
}

func TestCertSPIFFECheck_NoSPIFFE_Critical(t *testing.T) {
	ca := newTestCA(t)
	der := makeNoSPIFFELeafDER(t, ca)
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertSPIFFECheck("spiffe-missing", src)
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("no-SPIFFE cert: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("no-SPIFFE cert: expected Critical, got %v", result.Severity)
	}
}

// --- CertChainCheck ---

func TestCertChainCheck_ValidChain_OK(t *testing.T) {
	ca := newTestCA(t)
	der := makeValidLeafDER(t, ca)
	leafSrc := pemSource(derToPEM(der))
	bundleSrc := pemSource(ca.bundlePEM())

	chk := lpcanary.CertChainCheck("chain-valid", leafSrc, bundleSrc)
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("valid chain: expected OK=true, got %v / %v", result.Severity, result.Detail)
	}
}

func TestCertChainCheck_UntrustedCA_Critical(t *testing.T) {
	ca := newTestCA(t)
	untrustedCA := newTestCA(t) // different CA — leaf is NOT signed by ca
	der := makeValidLeafDER(t, untrustedCA)
	leafSrc := pemSource(derToPEM(der))
	bundleSrc := pemSource(ca.bundlePEM()) // bundle from the OTHER ca

	chk := lpcanary.CertChainCheck("chain-untrusted", leafSrc, bundleSrc)
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("untrusted chain: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("untrusted chain: expected Critical, got %v", result.Severity)
	}
}

// --- CertEKUCheck ---

func TestCertEKUCheck_BothEKUs_OK(t *testing.T) {
	ca := newTestCA(t)
	der := makeValidLeafDER(t, ca) // has ClientAuth + ServerAuth
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertEKUCheck("eku-both", src,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("both-EKU cert: expected OK=true, got %v / %v", result.Severity, result.Detail)
	}
}

func TestCertEKUCheck_MissingServerAuth_Flagged(t *testing.T) {
	ca := newTestCA(t)
	der := makeClientOnlyLeafDER(t, ca) // only ClientAuth
	src := pemSource(derToPEM(der))

	chk := lpcanary.CertEKUCheck("eku-missing-server", src,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("missing-ServerAuth cert: expected OK=false")
	}
	// Any non-Info severity is acceptable — the spec says Warn/Critical.
	if result.Severity == lpcanary.Info {
		t.Errorf("missing-ServerAuth cert: expected severity > Info, got Info")
	}
}

// --- CertExpiryCheck: PEM file source ---

func TestCertExpiryCheck_FilePath_Valid(t *testing.T) {
	ca := newTestCA(t)
	der := makeValidLeafDER(t, ca)
	path := writePEM(t, derToPEM(der))

	chk := lpcanary.CertExpiryCheck("expiry-file-valid", lpcanary.FileSource(path), 12*time.Hour)
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("file-source valid cert: expected OK=true, got %v / %q", result.Severity, result.Detail)
	}
}

func TestCertExpiryCheck_FilePath_Missing(t *testing.T) {
	chk := lpcanary.CertExpiryCheck("expiry-file-missing",
		lpcanary.FileSource("/nonexistent/cert.pem"), 12*time.Hour)
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("missing file: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("missing file: expected Critical, got %v", result.Severity)
	}
}

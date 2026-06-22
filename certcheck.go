package lpcanary

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

// CertSource is a function that returns a set of certificates to inspect.
// It allows both PEM-file sources (see FileSource) and live-endpoint sources
// (to be added in the next task alongside IdP/JWKS health probes).
type CertSource func() ([]*x509.Certificate, error)

// FileSource constructs a CertSource that reads PEM certificates from path.
// If the file cannot be read or contains no certificates, Run returns Critical.
func FileSource(path string) CertSource {
	return func() ([]*x509.Certificate, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", path, err)
		}
		certs, err := parsePEM(data)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", path, err)
		}
		if len(certs) == 0 {
			return nil, fmt.Errorf("%q contains no certificates", path)
		}
		return certs, nil
	}
}

// parsePEM decodes all CERTIFICATE PEM blocks from data.
func parsePEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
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
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// certExpiryCheck checks whether any certificate is expired, not-yet-valid,
// or expiring within the configured warn window.
type certExpiryCheck struct {
	name       string
	source     CertSource
	warnWindow time.Duration
}

// CertExpiryCheck returns a Check that:
//   - emits Critical if any cert is expired or not-yet-valid.
//   - emits Warn if any cert expires within warnWindow.
//   - emits OK (Info) otherwise, reporting the soonest NotAfter.
func CertExpiryCheck(name string, source CertSource, warnWindow time.Duration) Check {
	return &certExpiryCheck{name: name, source: source, warnWindow: warnWindow}
}

func (c *certExpiryCheck) Name() string { return c.name }

func (c *certExpiryCheck) Run(_ context.Context) Result {
	certs, err := c.source()
	if err != nil {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "failed to load certificates", Err: err}
	}
	now := time.Now()
	var soonest time.Time
	for _, cert := range certs {
		if soonest.IsZero() || cert.NotAfter.Before(soonest) {
			soonest = cert.NotAfter
		}
		if now.Before(cert.NotBefore) {
			return Result{
				Check:    c.name,
				OK:       false,
				Severity: Critical,
				Detail:   fmt.Sprintf("certificate not yet valid (NotBefore %s)", cert.NotBefore.Format(time.RFC3339)),
			}
		}
		if now.After(cert.NotAfter) {
			return Result{
				Check:    c.name,
				OK:       false,
				Severity: Critical,
				Detail:   fmt.Sprintf("certificate expired at %s", cert.NotAfter.Format(time.RFC3339)),
			}
		}
	}
	if !soonest.IsZero() && soonest.Before(now.Add(c.warnWindow)) {
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Warn,
			Detail:   fmt.Sprintf("certificate expiring soon at %s (within warn window %s)", soonest.Format(time.RFC3339), c.warnWindow),
		}
	}
	detail := "all certificates valid"
	if !soonest.IsZero() {
		detail = fmt.Sprintf("soonest expiry: %s", soonest.Format(time.RFC3339))
	}
	return Result{Check: c.name, OK: true, Severity: Info, Detail: detail}
}

// certSPIFFECheck verifies each leaf carries exactly one spiffe:// URI SAN.
type certSPIFFECheck struct {
	name   string
	source CertSource
}

// CertSPIFFECheck returns a Check that emits Critical if any certificate lacks
// exactly one spiffe:// URI SAN (zero or more than one both fail).
func CertSPIFFECheck(name string, source CertSource) Check {
	return &certSPIFFECheck{name: name, source: source}
}

func (c *certSPIFFECheck) Name() string { return c.name }

func (c *certSPIFFECheck) Run(_ context.Context) Result {
	certs, err := c.source()
	if err != nil {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "failed to load certificates", Err: err}
	}
	for i, cert := range certs {
		var spiffeURIs []string
		for _, u := range cert.URIs {
			if strings.EqualFold(u.Scheme, "spiffe") {
				spiffeURIs = append(spiffeURIs, u.String())
			}
		}
		switch len(spiffeURIs) {
		case 0:
			return Result{
				Check:    c.name,
				OK:       false,
				Severity: Critical,
				Detail:   fmt.Sprintf("certificate[%d] (CN=%s) has no SPIFFE URI SAN", i, cert.Subject.CommonName),
			}
		case 1:
			// good
		default:
			return Result{
				Check:    c.name,
				OK:       false,
				Severity: Critical,
				Detail:   fmt.Sprintf("certificate[%d] (CN=%s) has %d SPIFFE URI SANs, expected exactly 1", i, cert.Subject.CommonName, len(spiffeURIs)),
			}
		}
	}
	return Result{Check: c.name, OK: true, Severity: Info,
		Detail: fmt.Sprintf("all %d certificate(s) carry exactly one SPIFFE URI SAN", len(certs))}
}

// certChainCheck verifies that the leaf cert chain-verifies against a CA bundle.
type certChainCheck struct {
	name         string
	leafSource   CertSource
	bundleSource CertSource
}

// CertChainCheck returns a Check that emits Critical if the leaf certificate
// does not verify against the provided CA bundle.
func CertChainCheck(name string, leafSource, bundleSource CertSource) Check {
	return &certChainCheck{name: name, leafSource: leafSource, bundleSource: bundleSource}
}

func (c *certChainCheck) Name() string { return c.name }

func (c *certChainCheck) Run(_ context.Context) Result {
	leaves, err := c.leafSource()
	if err != nil {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "failed to load leaf certificate(s)", Err: err}
	}
	if len(leaves) == 0 {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "no leaf certificates found"}
	}

	bundleCerts, err := c.bundleSource()
	if err != nil {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "failed to load CA bundle", Err: err}
	}
	roots := x509.NewCertPool()
	for _, ca := range bundleCerts {
		roots.AddCert(ca)
	}

	opts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	leaf := leaves[0]
	// Allow expired certs to pass chain check (expiry is handled by CertExpiryCheck).
	opts.CurrentTime = leaf.NotBefore.Add(time.Second)

	if _, err := leaf.Verify(opts); err != nil {
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Critical,
			Detail:   fmt.Sprintf("certificate chain verification failed: %v", err),
			Err:      err,
		}
	}
	return Result{Check: c.name, OK: true, Severity: Info,
		Detail: "certificate chain verified against bundle"}
}

// certEKUCheck verifies the leaf carries all required extended key usages.
type certEKUCheck struct {
	name   string
	source CertSource
	want   []x509.ExtKeyUsage
}

// CertEKUCheck returns a Check that emits Critical if the leaf certificate is
// missing any of the required extended key usages.
func CertEKUCheck(name string, source CertSource, want []x509.ExtKeyUsage) Check {
	return &certEKUCheck{name: name, source: source, want: want}
}

func (c *certEKUCheck) Name() string { return c.name }

func (c *certEKUCheck) Run(_ context.Context) Result {
	certs, err := c.source()
	if err != nil {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "failed to load certificates", Err: err}
	}
	if len(certs) == 0 {
		return Result{Check: c.name, OK: false, Severity: Critical,
			Detail: "no certificates found"}
	}
	leaf := certs[0]

	has := make(map[x509.ExtKeyUsage]bool)
	for _, u := range leaf.ExtKeyUsage {
		has[u] = true
	}
	var missing []string
	for _, w := range c.want {
		if !has[w] {
			missing = append(missing, ekuName(w))
		}
	}
	if len(missing) > 0 {
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Critical,
			Detail:   fmt.Sprintf("certificate (CN=%s) missing EKU(s): %s", leaf.Subject.CommonName, strings.Join(missing, ", ")),
		}
	}
	return Result{Check: c.name, OK: true, Severity: Info,
		Detail: fmt.Sprintf("certificate carries all required EKUs (%d checked)", len(c.want))}
}

// ekuName returns a readable label for an ExtKeyUsage value.
func ekuName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageServerAuth:
		return "ServerAuth"
	case x509.ExtKeyUsageClientAuth:
		return "ClientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "CodeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "EmailProtection"
	case x509.ExtKeyUsageTimeStamping:
		return "TimeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSPSigning"
	default:
		return fmt.Sprintf("EKU(%d)", u)
	}
}

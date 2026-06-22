package lpcanary

// jwkscheck.go — JWKSCheck: IdP / JWKS health probe (SP-8 Task 2).
//
// Verifies that the JWKS endpoint is reachable, returns valid JSON,
// contains at least one key, and that every key is a well-formed EdDSA
// (OKP/Ed25519) key.  Any key using a weaker algorithm (RSA, HMAC, EC P-256,
// …) is flagged Critical, because this system is EdDSA-only.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// jwksKey is a single JSON Web Key.
type jwksKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
}

// jwksDoc is the top-level JWKS document.
type jwksDoc struct {
	Keys []jwksKey `json:"keys"`
}

// jwksCheck implements the JWKS health probe.
type jwksCheck struct {
	name       string
	jwksURL    string
	httpClient *http.Client
}

// JWKSCheck returns a Check that GETs jwksURL and validates every key:
//   - HTTP 200
//   - Valid JSON
//   - At least one key present
//   - Each key: kty=OKP, crv=Ed25519, alg=EdDSA, kid present, x valid base64url
//
// httpClient may be nil (defaults to http.DefaultClient).
// Critical severity on any failure; Info + key-count/kids on success.
func JWKSCheck(name, jwksURL string, httpClient *http.Client) Check {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &jwksCheck{name: name, jwksURL: jwksURL, httpClient: httpClient}
}

func (c *jwksCheck) Name() string { return c.name }

func (c *jwksCheck) Run(ctx context.Context) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, nil)
	if err != nil {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("failed to build JWKS request: %v", err), Err: err,
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("JWKS endpoint unreachable: %v", err), Err: err,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("JWKS endpoint returned HTTP %d (want 200)", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("failed to read JWKS response body: %v", err), Err: err,
		}
	}

	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("JWKS response is not valid JSON: %v", err), Err: err,
		}
	}

	if len(doc.Keys) == 0 {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: "JWKS contains no keys",
		}
	}

	var kids []string
	for i, key := range doc.Keys {
		if err := validateEdDSAKey(key); err != nil {
			return Result{
				Check: c.name, OK: false, Severity: Critical,
				Detail: fmt.Sprintf("key[%d] (kid=%q) failed validation: %v", i, key.Kid, err),
			}
		}
		kids = append(kids, key.Kid)
	}

	return Result{
		Check:    c.name,
		OK:       true,
		Severity: Info,
		Detail: fmt.Sprintf("%d key(s) — kids: [%s]",
			len(doc.Keys), strings.Join(kids, ", ")),
	}
}

// validateEdDSAKey checks that a JWK is a well-formed EdDSA key.
func validateEdDSAKey(k jwksKey) error {
	if k.Kty != "OKP" {
		return fmt.Errorf("kty=%q, want OKP (this system is EdDSA-only; RSA/EC keys are not permitted)", k.Kty)
	}
	if k.Crv != "Ed25519" {
		return fmt.Errorf("crv=%q, want Ed25519", k.Crv)
	}
	if k.Alg != "" && k.Alg != "EdDSA" {
		return fmt.Errorf("alg=%q, want EdDSA (or omitted)", k.Alg)
	}
	if k.Kid == "" {
		return fmt.Errorf("kid is missing or empty")
	}
	if k.X == "" {
		return fmt.Errorf("x (public key material) is missing")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return fmt.Errorf("x is not valid base64url: %v", err)
	}
	// Ed25519 public key must be exactly 32 bytes.
	if len(xBytes) != 32 {
		return fmt.Errorf("x decodes to %d bytes, want 32 (Ed25519 public key size)", len(xBytes))
	}
	return nil
}

// cmd/lpcanary — security 巡检 CLI for the unified-auth infrastructure (SP-8).
//
// Usage:
//
//	lpcanary [-config path] [-json]
//
// Exit codes:
//
//	0   all checks passed
//	1   one or more checks failed (posture violation → alert)
//
// Configuration is a JSON file describing which checks to run and against which
// certificate sources or live endpoints.  Omitting -config runs a runner with no
// checks (always 0).
//
// Supported check types:
//
//	cert_expiry    — PEM file expiry check
//	cert_spiffe    — SPIFFE URI SAN presence check
//	cert_chain     — certificate chain verification
//	cert_eku       — extended key usage check
//	jwks           — IdP/JWKS health probe (EdDSA-only)
//	fail_closed    — auth fail-closed regression probe
//	tls            — TLS version hardening probe (TLS 1.3 required)
//	mtls_required  — mTLS enforcement probe (no-client-cert dial must be rejected)
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/suminerProxy/lpcanary"
)

// configFile is the JSON config schema for lpcanary.
//
// Example:
//
//	{
//	  "checks": [
//	    {
//	      "type": "cert_expiry",
//	      "name": "vpn-server-cert",
//	      "path": "/etc/lpcanary/certs/vpn-server.pem",
//	      "warn_before": "336h"
//	    },
//	    {
//	      "type": "cert_spiffe",
//	      "name": "vpn-server-spiffe",
//	      "path": "/etc/lpcanary/certs/vpn-server.pem"
//	    },
//	    {
//	      "type": "cert_chain",
//	      "name": "vpn-server-chain",
//	      "path": "/etc/lpcanary/certs/vpn-server.pem",
//	      "bundle": "/etc/lpcanary/certs/ca-bundle.pem"
//	    },
//	    {
//	      "type": "cert_eku",
//	      "name": "vpn-server-eku",
//	      "path": "/etc/lpcanary/certs/vpn-server.pem",
//	      "want_eku": ["ServerAuth", "ClientAuth"]
//	    },
//	    {
//	      "type": "jwks",
//	      "name": "idp-jwks",
//	      "url": "https://auth.lprunner.xyz/.well-known/jwks.json"
//	    },
//	    {
//	      "type": "fail_closed",
//	      "name": "edge-auth-gate",
//	      "url": "https://api.lprunner.xyz/v2/lp",
//	      "invalid_bearer": "invalid-canary-token"
//	    },
//	    {
//	      "type": "tls",
//	      "name": "edge-tls",
//	      "host_port": "api.lprunner.xyz:443",
//	      "detect_plaintext": true
//	    },
//	    {
//	      "type": "mtls_required",
//	      "name": "idp-mtls",
//	      "host_port": "auth.lprunner.xyz:8443"
//	    }
//	  ]
//	}
type configFile struct {
	Checks []checkConfig `json:"checks"`
}

type checkConfig struct {
	// Shared fields.
	Type string `json:"type"` // cert_expiry | cert_spiffe | cert_chain | cert_eku | jwks | fail_closed | tls | mtls_required
	Name string `json:"name"` // human-readable label

	// cert_* fields.
	Path       string   `json:"path"`        // PEM file path (leaf)
	Bundle     string   `json:"bundle"`      // PEM file path (CA bundle) — cert_chain only
	WarnBefore string   `json:"warn_before"` // duration string — cert_expiry only (default 336h = 14 days)
	WantEKU    []string `json:"want_eku"`    // cert_eku only: "ServerAuth", "ClientAuth", …

	// jwks / fail_closed fields.
	URL           string `json:"url"`            // jwks | fail_closed: endpoint URL
	InvalidBearer string `json:"invalid_bearer"` // fail_closed only: deliberately-invalid token to probe with

	// tls / mtls_required fields.
	HostPort        string `json:"host_port"`        // host:port to dial
	DetectPlaintext bool   `json:"detect_plaintext"` // tls only: also detect plaintext HTTP acceptance
}

func main() {
	configPath := flag.String("config", "", "path to JSON config file (optional)")
	jsonOut := flag.Bool("json", false, "emit JSON output in addition to text")
	flag.Parse()

	runner := &lpcanary.Runner{}

	if *configPath != "" {
		data, err := os.ReadFile(*configPath)
		if err != nil {
			log.Fatalf("lpcanary: read config %q: %v", *configPath, err)
		}
		var cfg configFile
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("lpcanary: parse config %q: %v", *configPath, err)
		}
		for _, cc := range cfg.Checks {
			chk, err := buildCheck(cc)
			if err != nil {
				log.Fatalf("lpcanary: build check %q: %v", cc.Name, err)
			}
			runner.Add(chk)
		}
	}

	report := runner.Run(context.Background())

	fmt.Print(report.Text())
	if *jsonOut {
		fmt.Print(report.JSON())
	}

	os.Exit(report.ExitCode())
}

// buildCheck constructs a Check from a config entry.
func buildCheck(cc checkConfig) (lpcanary.Check, error) {
	switch cc.Type {
	case "cert_expiry":
		warn := 336 * time.Hour // 14 days default
		if cc.WarnBefore != "" {
			d, err := time.ParseDuration(cc.WarnBefore)
			if err != nil {
				return nil, fmt.Errorf("warn_before %q: %w", cc.WarnBefore, err)
			}
			warn = d
		}
		return lpcanary.CertExpiryCheck(cc.Name, lpcanary.FileSource(cc.Path), warn), nil

	case "cert_spiffe":
		return lpcanary.CertSPIFFECheck(cc.Name, lpcanary.FileSource(cc.Path)), nil

	case "cert_chain":
		if cc.Bundle == "" {
			return nil, fmt.Errorf("cert_chain check %q requires a bundle path", cc.Name)
		}
		return lpcanary.CertChainCheck(cc.Name,
			lpcanary.FileSource(cc.Path),
			lpcanary.FileSource(cc.Bundle)), nil

	case "cert_eku":
		ekus, err := parseEKUs(cc.WantEKU)
		if err != nil {
			return nil, fmt.Errorf("check %q: %w", cc.Name, err)
		}
		return lpcanary.CertEKUCheck(cc.Name, lpcanary.FileSource(cc.Path), ekus), nil

	case "jwks":
		if cc.URL == "" {
			return nil, fmt.Errorf("jwks check %q requires a url", cc.Name)
		}
		return lpcanary.JWKSCheck(cc.Name, cc.URL, nil), nil

	case "fail_closed":
		if cc.URL == "" {
			return nil, fmt.Errorf("fail_closed check %q requires a url", cc.Name)
		}
		return lpcanary.FailClosedCheck(cc.Name, cc.URL, http.DefaultClient,
			lpcanary.FailClosedOpts{InvalidBearer: cc.InvalidBearer}), nil

	case "tls":
		if cc.HostPort == "" {
			return nil, fmt.Errorf("tls check %q requires a host_port", cc.Name)
		}
		return lpcanary.TLSCheck(cc.Name, cc.HostPort, lpcanary.TLSCheckOpts{
			DetectPlaintext: cc.DetectPlaintext,
		}), nil

	case "mtls_required":
		if cc.HostPort == "" {
			return nil, fmt.Errorf("mtls_required check %q requires a host_port", cc.Name)
		}
		return lpcanary.MTLSRequiredCheck(cc.Name, cc.HostPort, lpcanary.MTLSCheckOpts{}), nil

	default:
		return nil, fmt.Errorf("unknown check type %q (known: cert_expiry, cert_spiffe, cert_chain, cert_eku, jwks, fail_closed, tls, mtls_required)", cc.Type)
	}
}

// parseEKUs converts string labels to x509.ExtKeyUsage values.
func parseEKUs(names []string) ([]x509.ExtKeyUsage, error) {
	ekuMap := map[string]x509.ExtKeyUsage{
		"ServerAuth":      x509.ExtKeyUsageServerAuth,
		"ClientAuth":      x509.ExtKeyUsageClientAuth,
		"CodeSigning":     x509.ExtKeyUsageCodeSigning,
		"EmailProtection": x509.ExtKeyUsageEmailProtection,
		"TimeStamping":    x509.ExtKeyUsageTimeStamping,
		"OCSPSigning":     x509.ExtKeyUsageOCSPSigning,
	}
	var out []x509.ExtKeyUsage
	for _, n := range names {
		v, ok := ekuMap[n]
		if !ok {
			return nil, fmt.Errorf("unknown EKU name %q (known: ServerAuth, ClientAuth, CodeSigning, EmailProtection, TimeStamping, OCSPSigning)", n)
		}
		out = append(out, v)
	}
	return out, nil
}

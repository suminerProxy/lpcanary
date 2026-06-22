# lpcanary

Security 巡检 (inspection) framework for the unified-auth infrastructure (SP-8).

`lpcanary` continuously verifies the auth infrastructure's security posture —
certificate validity/expiry, SPIFFE identity correctness, chain trust, and EKU
hardening. It runs as a CLI invoked by cron or hermes (SP-7) and exits non-zero
on any posture violation so that alerting requires no extra glue.

---

## Check types (Task 1 — certificate checks)

All checks are constructed with a **source** — either a PEM file path via
`FileSource(path)` or any `func() ([]*x509.Certificate, error)` so live-endpoint
sources (e.g. TLS handshake, JWKS endpoint) can be wired in without changing the
check logic.

| Type | Constructor | What it verifies |
|---|---|---|
| `cert_expiry` | `CertExpiryCheck(name, src, warnWindow)` | Critical if expired/not-yet-valid; Warn if expiring within `warnWindow`; reports soonest NotAfter |
| `cert_spiffe` | `CertSPIFFECheck(name, src)` | Critical if any cert does not carry **exactly one** `spiffe://` URI SAN |
| `cert_chain` | `CertChainCheck(name, leafSrc, bundleSrc)` | Critical if the leaf does not verify against the CA bundle |
| `cert_eku` | `CertEKUCheck(name, src, want)` | Critical if the leaf is missing any required extended key usage |

Deferred to the **next task**: live-target checks (IdP discovery endpoint, JWKS
health, fail-closed HTTP probe, mTLS handshake probe, WireGuard mesh
connectivity expectations).

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All checks passed — posture is healthy |
| `1` | One or more checks failed — posture violation → alert |

This makes `lpcanary` directly usable in `cron`, `systemd` `OnFailure=`, and
hermes health-gate loops without any wrapper script.

---

## CLI usage

```sh
# Run all checks defined in a JSON config; print text report; exit non-zero on failure.
lpcanary -config /etc/lpcanary/config.json

# Same but also emit a machine-readable JSON report.
lpcanary -config /etc/lpcanary/config.json -json
```

### Config file format

```json
{
  "checks": [
    {
      "type": "cert_expiry",
      "name": "vpn-server-cert",
      "path": "/etc/lpcanary/certs/vpn-server.pem",
      "warn_before": "336h"
    },
    {
      "type": "cert_spiffe",
      "name": "vpn-server-spiffe",
      "path": "/etc/lpcanary/certs/vpn-server.pem"
    },
    {
      "type": "cert_chain",
      "name": "vpn-server-chain",
      "path": "/etc/lpcanary/certs/vpn-server.pem",
      "bundle": "/etc/lpcanary/certs/ca-bundle.pem"
    },
    {
      "type": "cert_eku",
      "name": "vpn-server-eku",
      "path": "/etc/lpcanary/certs/vpn-server.pem",
      "want_eku": ["ServerAuth", "ClientAuth"]
    }
  ]
}
```

`warn_before` accepts any Go `time.Duration` string (`336h` = 14 days, `720h` = 30 days, etc.).

---

## Library usage

```go
import "github.com/suminerProxy/lpcanary"

runner := &lpcanary.Runner{}

// File-based source.
runner.Add(lpcanary.CertExpiryCheck("my-cert",
    lpcanary.FileSource("/etc/certs/server.pem"),
    14*24*time.Hour))

// Inline source (e.g. from a live TLS handshake).
runner.Add(lpcanary.CertSPIFFECheck("live-cert", func() ([]*x509.Certificate, error) {
    // ... fetch certs from TLS connection or JWKS endpoint
    return certs, nil
}))

report := runner.Run(context.Background())
fmt.Print(report.Text())
os.Exit(report.ExitCode())
```

---

## Severity levels

| Level | Meaning |
|---|---|
| `Info` | Informational; no action needed |
| `Warn` | Degraded posture (e.g. cert expiring soon); investigate |
| `Critical` | Active posture violation (expired cert, missing SPIFFE SAN, untrusted chain); immediate action required |

`Report.MaxSeverity()` returns the highest severity across all results.
`Report.ExitCode()` returns `1` if any check failed (Warn or Critical), `0` otherwise.

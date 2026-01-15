# RFC 8705 Mutual-TLS Client Authentication - Technical Specification

## Overview

This document describes the technical specification for implementing RFC 8705
(OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens)
in the ZITADEL OIDC library.

## Specification Reference

- **RFC 8705**: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
- **URL**: https://www.rfc-editor.org/rfc/rfc8705.html

## Scope

This implementation covers:

1. **Client Authentication Methods**
   - `tls_client_auth` - PKI-based client authentication
   - `self_signed_tls_client_auth` - Self-signed certificate authentication

2. **Certificate-Bound Access Tokens**
   - Token binding via `cnf` claim with `x5t#S256` thumbprint
   - Token introspection with certificate binding verification

3. **Discovery Metadata**
   - `tls_client_certificate_bound_access_tokens`
   - `mtls_endpoint_aliases`

---

## RFC 8705 Compliance Matrix

| RFC Section | Feature | Implementation Status |
|-------------|---------|----------------------|
| 2.1 | PKI Mutual-TLS (`tls_client_auth`) | Planned |
| 2.2 | Self-Signed Certificate (`self_signed_tls_client_auth`) | Planned |
| 2.1.2 / 2.2.2 | Client Registration Metadata | Planned |
| 3 | Certificate-Bound Access Tokens | Planned |
| 3.1 | JWT Certificate Thumbprint Confirmation | Planned |
| 3.2 | Confirmation Method for Introspection | Planned |
| 3.4 | Client Intention to Use mTLS | Planned |
| 4 | Resource Access with Certificate-Bound Tokens | Planned |
| 5 | Authorization Server Metadata | Planned |

---

## Architecture

### High-Level Flow

```
┌──────────────────────────────────────────────────────────────────────────┐
│                           OAuth/OIDC Flow with mTLS                       │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                           │
│  ┌─────────────┐                         ┌─────────────────────────────┐ │
│  │   Client    │                         │   Authorization Server (OP)  │ │
│  │             │                         │                              │ │
│  │ ┌─────────┐ │    TLS Handshake        │  ┌────────────────────────┐ │ │
│  │ │  Cert   │─┼────────────────────────▶│  │  Certificate Extract   │ │ │
│  │ │  +Key   │ │    Client Certificate   │  │  (TLS or Header)       │ │ │
│  │ └─────────┘ │                         │  └───────────┬────────────┘ │ │
│  │             │                         │              │              │ │
│  │             │    Token Request        │  ┌───────────▼────────────┐ │ │
│  │             │────────────────────────▶│  │ Certificate Validation │ │ │
│  │             │    (grant_type, etc.)   │  │  - CA Chain            │ │ │
│  │             │                         │  │  - Policy OID          │ │ │
│  │             │                         │  │  - EKU                 │ │ │
│  │             │                         │  │  - Subject DN/SAN      │ │ │
│  │             │                         │  └───────────┬────────────┘ │ │
│  │             │                         │              │              │ │
│  │             │    Access Token         │  ┌───────────▼────────────┐ │ │
│  │             │◀───────────────────────│  │   Token Generation     │ │ │
│  │             │    (with cnf claim)     │  │   cnf.x5t#S256 =       │ │ │
│  │             │                         │  │   SHA256(cert.Raw)     │ │ │
│  └─────────────┘                         │  └────────────────────────┘ │ │
│                                          └─────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────┘
```

### Certificate Validation Flow (tls_client_auth)

```
┌──────────────────────────────────────────────────────────────────────┐
│                    Certificate Validation Pipeline                    │
├──────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  1. Certificate Extraction                                            │
│     ├── From TLS Connection: r.TLS.PeerCertificates[0]               │
│     └── From Proxy Header: X-Client-Cert (configurable)              │
│                                                                       │
│  2. CA Chain Validation                                               │
│     ├── Global Trust Store (x509.CertPool)                           │
│     └── Client-Specific Trust Store (optional override)              │
│                                                                       │
│  3. OID Validation (Optional)                                         │
│     ├── Policy OID: cert.PolicyIdentifiers                           │
│     │   ├── Global Required OIDs                                     │
│     │   └── Client-Specific Required OIDs                            │
│     └── Extended Key Usage: cert.ExtKeyUsage                         │
│         ├── Global Required EKUs                                     │
│         └── Client-Specific Required EKUs                            │
│                                                                       │
│  4. Client Identifier Validation (one of)                             │
│     ├── Subject DN: tls_client_auth_subject_dn                       │
│     ├── SAN DNS: tls_client_auth_san_dns                             │
│     ├── SAN URI: tls_client_auth_san_uri                             │
│     ├── SAN IP: tls_client_auth_san_ip                               │
│     └── SAN Email: tls_client_auth_san_email                         │
│                                                                       │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Detailed Design

### 1. Client Authentication Methods

#### 1.1 tls_client_auth (PKI-based)

**RFC 8705 Section 2.1** defines PKI-based client authentication where:
- The client certificate is validated against a trusted CA chain
- Client identity is verified via Subject DN or Subject Alternative Name (SAN)
- **IMPORTANT:** The `client_id` parameter MUST be included in the token request (RFC 8705 requirement)

**Validation Steps:**
1. Verify certificate chain against Trust Store
2. Validate Policy OIDs (if configured)
3. Validate Extended Key Usage (if configured)
4. Match client identifier (Subject DN or SAN)

**Client Registration Parameters:**

| Parameter | Description |
|-----------|-------------|
| `tls_client_auth_subject_dn` | Expected Subject Distinguished Name (RFC 4514 format, see [Subject DN Comparison](#2-subject-dn-comparison)) |
| `tls_client_auth_san_dns` | Expected DNS SAN value |
| `tls_client_auth_san_uri` | Expected URI SAN value |
| `tls_client_auth_san_ip` | Expected IP Address SAN value |
| `tls_client_auth_san_email` | Expected Email SAN value |

#### 1.2 self_signed_tls_client_auth

**RFC 8705 Section 2.2** defines self-signed certificate authentication where:
- Client pre-registers certificate(s) via `jwks` or `jwks_uri`
- No CA chain validation is performed
- Certificate is matched by thumbprint comparison

**Validation Steps:**
1. Calculate SHA-256 thumbprint of presented certificate
2. Compare against registered certificate thumbprints
3. Return success if any match is found

### 2. Certificate-Bound Access Tokens

#### 2.1 Token Generation

When certificate-bound access tokens are enabled for the client (RFC 8705 Section 3.4) and supported by the provider:
- Calculate `x5t#S256` = base64url(SHA256(certificate.Raw))
- Include `cnf` claim in access token

**JWT Access Token Structure:**
```json
{
  "iss": "https://idp.example.com",
  "sub": "user123",
  "aud": "client456",
  "exp": 1234567890,
  "cnf": {
    "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
  }
}
```

#### 2.2 Token Introspection

For certificate-bound tokens, introspection response includes:
```json
{
  "active": true,
  "cnf": {
    "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
  }
}
```

Resource servers MUST:
1. Extract client certificate from TLS connection
2. Calculate certificate thumbprint
3. Compare with `cnf.x5t#S256` from introspection response
4. Reject request if thumbprints do not match

### 3. Trust Store Configuration

#### 3.1 Global Trust Store

Applied to all clients using `tls_client_auth`:
```go
type MTLSConfig struct {
    TrustStore         *x509.CertPool
    RequiredPolicyOIDs []asn1.ObjectIdentifier
    RequiredEKUs       []x509.ExtKeyUsage
}
```

#### 3.2 Client-Specific Trust Store

Overrides global Trust Store for specific clients:
```go
type MTLSClientConfig struct {
    ClientTrustStore   *x509.CertPool          // Overrides global
    RequiredPolicyOIDs []asn1.ObjectIdentifier // Additional to global
    RequiredEKUs       []x509.ExtKeyUsage      // Additional to global
}
```

**Trust Store Priority:**
1. If `ClientTrustStore` is set -> use client-specific Trust Store
2. Otherwise -> use global Trust Store

**OID/EKU Validation:**
- Global requirements are always validated
- Client-specific requirements are validated additionally (AND logic)

### 4. Reverse Proxy Support

For deployments where TLS termination occurs at a reverse proxy:

```
┌─────────┐     HTTPS     ┌─────────────┐     HTTP      ┌──────┐
│ Client  │──────────────▶│   Proxy     │──────────────▶│  OP  │
│  +Cert  │               │ (TLS Term)  │  +X-Client-   │      │
└─────────┘               └─────────────┘   Cert Header └──────┘
```

**⚠️ CRITICAL SECURITY WARNING:**

Header-based certificate extraction **breaks Proof-of-Possession (PoP)**. When certificates are passed via HTTP headers:
- The OP cannot verify that the client possesses the private key
- Any entity with access to the public certificate can impersonate the client
- This mode should ONLY be used when the proxy-OP channel is **completely trusted**

**Configuration (Explicit Opt-In Required):**

Header extraction is **DISABLED by default**. To enable:

1. `EnableProxyHeaders`: Must be explicitly set to `true` (default: `false`)
2. `CertificateHeader`: Header name (no default - must be specified)
3. `CertificateHeaderFormat`: Encoding format (required, no auto-detection by default)
4. `TrustedProxyCIDRs`: CIDR ranges of trusted proxy IPs (**REQUIRED** when `EnableProxyHeaders=true`)

**Fail-Closed Policy for TrustedProxyCIDRs:**

When `EnableProxyHeaders=true`, `TrustedProxyCIDRs` is **REQUIRED** (fail-closed):

- If `TrustedProxyCIDRs` is empty/nil, configuration validation MUST fail at startup
- Requests from IPs outside `TrustedProxyCIDRs` MUST be rejected (not fall back to TLS)
- This prevents accidental exposure if the OP becomes directly accessible

```go
// Configuration validation (at startup)
if config.EnableProxyHeaders {
    if len(config.TrustedProxyCIDRs) == 0 {
        return errors.New("TrustedProxyCIDRs is required when EnableProxyHeaders is true")
    }
    if config.CertificateHeader == "" {
        return errors.New("CertificateHeader is required when EnableProxyHeaders is true")
    }
    if config.CertificateHeaderFormat == "" {
        return errors.New("CertificateHeaderFormat is required when EnableProxyHeaders is true")
    }
}

// Request handling (at runtime)
if config.EnableProxyHeaders {
    // Use the socket remote address; do not trust X-Forwarded-For for security decisions here.
    remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
    if err != nil {
        return nil, oidc.ErrInvalidClient().WithDescription("invalid remote address")
    }
    if !isFromTrustedProxy(remoteHost, config.TrustedProxyCIDRs) {
        // Fail-closed: reject, do NOT fall back to r.TLS.PeerCertificates
        return nil, oidc.ErrInvalidClient().WithDescription("request not from trusted proxy")
    }
    // Extract from header...
}
```

**Supported Header Formats:**

| Format | Description | Example Proxies |
|--------|-------------|-----------------|
| `pem-urlencoded` | URL-encoded PEM | Nginx |
| `pem-base64` | Base64-encoded PEM | Custom |
| `der-base64` | Base64-encoded DER | AWS ALB |
| `xfcc` | Envoy `X-Forwarded-Client-Cert` (XFCC) header parsing (URL-escaped `Cert=` and optional `Chain=`) | Envoy |

**Certificate Chain in Headers:**

Some proxies can forward the entire certificate chain. The implementation supports:
- Multiple PEM blocks in a single header (concatenated)
- Envoy's `X-Forwarded-Client-Cert` (XFCC) format with `Chain=` field

**Security Requirements (MUST):**
- Proxy-to-OP communication MUST use mTLS or be on a private network
- When `EnableProxyHeaders=true`, OP MUST validate the request originates from `TrustedProxyCIDRs` and MUST reject requests outside those ranges (fail-closed; no fallback to TLS)
- Proxy MUST strip certificate headers from incoming external requests
- If OP is directly accessible, header-based extraction MUST be disabled
- When `EnableProxyHeaders=true`, the forwarded certificate header MUST take precedence over `r.TLS.PeerCertificates` to avoid accidentally treating the proxy's own client certificate (proxy-to-OP mTLS) as the end-client certificate.

---

## Discovery Metadata

### Token Endpoint Auth Methods

```json
{
  "token_endpoint_auth_methods_supported": [
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth"
  ]
}
```

### Certificate-Bound Tokens

```json
{
  "tls_client_certificate_bound_access_tokens": true
}
```

### MTLS Endpoint Aliases (Optional)

```json
{
  "mtls_endpoint_aliases": {
    "token_endpoint": "https://mtls.idp.example.com/token",
    "introspection_endpoint": "https://mtls.idp.example.com/introspect",
    "revocation_endpoint": "https://mtls.idp.example.com/revoke"
  }
}
```

**Configuration:** Set `MTLSEndpointAliases` in the provider config to output these values in Discovery. The actual separate listener/host provisioning is a deployment concern (e.g., separate TLS config requiring client certificates).

**Note on Resource Server Policy (RFC 8705 Section 3):** Resource servers cannot dynamically request client certificates after seeing a token - TLS negotiation happens before the HTTP request. Therefore, `mtls_endpoint_aliases` helps clients know which endpoints require mTLS upfront.

---

## Security Considerations

### 1. Certificate Validation

- **CA Trust**: Only accept certificates from explicitly trusted CAs
- **Revocation**: Consider implementing CRL/OCSP checking (out of scope for initial implementation)
- **Expiration**: Expired certificates MUST be rejected

### 2. Subject DN Comparison

Subject Distinguished Names MUST be compared using RFC 4517 `distinguishedNameMatch` semantics for the **entire DN**, not partial component matching:

**RFC 4517 distinguishedNameMatch Rules:**

- The entire RDNSequence must match (same number of RDNs, same order)
- Each RDN must contain the same attribute types with matching values
- Attribute type OIDs are compared for equality
- Attribute values use the matching rule for that attribute type
- Multi-valued RDNs must have all components match (order-independent within RDN)

**IMPORTANT:** Partial or component-wise matching (comparing only CN, O, OU individually) is NOT compliant and may result in false acceptance.

**Implementation Requirements:**

1. Parse expected DN string (RFC 4514 format) into RDNSequence
2. Extract certificate's Subject as RDNSequence
3. Compare RDNSequences for structural equality
4. Apply appropriate matching rules per attribute type

**Implementation Note:** Go's `x509.Certificate.Subject.String()` does NOT produce RFC 4514 compliant output. Use a DN parser for RFC 4514 input (e.g. `github.com/go-ldap/ldap/v3`), but implement RFC 4517 `distinguishedNameMatch` matching-rule semantics yourself:

**Recommended Implementation Strategy (No String Conversion):**

```go
import (
    "crypto/x509/pkix"
    "encoding/asn1"
    "strings"

    "github.com/go-ldap/ldap/v3"
)

// matchSubjectDN compares certificate Subject DN with expected DN (RFC 4514 format).
// Uses pkix.Name.ToRDNSequence() directly to avoid string conversion issues.
func matchSubjectDN(cert *x509.Certificate, expectedDN string) (bool, error) {
    // Parse expected DN string (RFC 4514 format) using go-ldap
    expected, err := ldap.ParseDN(expectedDN)
    if err != nil {
        return false, fmt.Errorf("invalid expected DN: %w", err)
    }

    // Get certificate Subject as RDNSequence directly (no string conversion)
    certRDNs := cert.Subject.ToRDNSequence()

    // Convert go-ldap's parsed DN to comparable format
    return rdnSequenceEqual(certRDNs, expected), nil
}

// rdnSequenceEqual implements RFC 4517 distinguishedNameMatch semantics.
func rdnSequenceEqual(certRDNs pkix.RDNSequence, expectedDN *ldap.DN) bool {
    if len(certRDNs) != len(expectedDN.RDNs) {
        return false
    }

    for i := range certRDNs {
        if !rdnEqual(certRDNs[i], expectedDN.RDNs[i]) {
            return false
        }
    }
    return true
}

// rdnEqual compares a single RDN (handles multi-valued RDNs).
// Attribute type matching: OID equality OR short name mapping (CN, O, OU, etc.)
func rdnEqual(certRDN pkix.RelativeDistinguishedNameSET, expectedRDN *ldap.RelativeDN) bool {
    if len(certRDN) != len(expectedRDN.Attributes) {
        return false
    }

    // Multi-valued RDN: order-independent comparison
    matched := make([]bool, len(expectedRDN.Attributes))
    for _, certAttr := range certRDN {
        found := false
        for j, expAttr := range expectedRDN.Attributes {
            if matched[j] {
                continue
            }
            if attrTypeEqual(certAttr.Type, expAttr.Type) &&
               attrValueEqual(certAttr.Type, certAttr.Value, expAttr.Value) {
                matched[j] = true
                found = true
                break
            }
        }
        if !found {
            return false
        }
    }
    return true
}

// attrTypeEqual compares attribute types (OID or short name).
// Supports common short names: CN, O, OU, C, ST, L, STREET, SERIALNUMBER, etc.
var shortNameToOID = map[string]asn1.ObjectIdentifier{
    "CN":           {2, 5, 4, 3},
    "O":            {2, 5, 4, 10},
    "OU":           {2, 5, 4, 11},
    "C":            {2, 5, 4, 6},
    "ST":           {2, 5, 4, 8},
    "L":            {2, 5, 4, 7},
    "STREET":       {2, 5, 4, 9},
    "SERIALNUMBER": {2, 5, 4, 5},
    // Add more as needed per RFC 4519
}

func attrTypeEqual(certOID asn1.ObjectIdentifier, expectedType string) bool {
    // If expectedType is a short name, convert to OID
    if oid, ok := shortNameToOID[strings.ToUpper(expectedType)]; ok {
        return certOID.Equal(oid)
    }
    // Otherwise, parse as OID string (e.g., "2.5.4.3")
    // ... OID string parsing logic ...
    return false
}

// attrValueEqual applies RFC 4517 matching rules per attribute type.
// Most DN attributes use caseIgnoreMatch (case-insensitive, whitespace normalized).
func attrValueEqual(attrType asn1.ObjectIdentifier, certValue, expectedValue any) bool {
    certStr := fmt.Sprintf("%v", certValue)
    expStr := fmt.Sprintf("%v", expectedValue)

    // RFC 4517: caseIgnoreMatch for most attributes
    // - Fold to lowercase
    // - Normalize whitespace (collapse multiple spaces to single space, trim)
    return normalizeForMatch(certStr) == normalizeForMatch(expStr)
}

func normalizeForMatch(s string) string {
    // Trim leading/trailing whitespace
    s = strings.TrimSpace(s)
    // Collapse multiple spaces to single space
    s = strings.Join(strings.Fields(s), " ")
    // Case-insensitive (ASCII-focused). If you need full Unicode case folding,
    // compare normalized strings with strings.EqualFold instead of ToLower.
    return strings.ToLower(s)
}
```

**RFC 4517/4518 Compliance Note:**

This implementation uses **simplified matching** for attribute values:
- ASCII-focused case folding (`strings.ToLower`)
- Basic whitespace normalization

Full RFC 4518 compliance would require:
- Unicode case folding (NFKC normalization)
- Insignificant space handling per string type (DirectoryString, PrintableString, etc.)

For most PKI deployments using ASCII-only DNs, the simplified approach is sufficient. Document this limitation in your implementation if strict RFC compliance is required.

**SAN Comparison Rules:**

| SAN Type | Comparison Rule | Implementation Details |
|----------|-----------------|------------------------|
| DNS | Case-insensitive | `strings.EqualFold(certDNS, expectedDNS)` |
| URI | Basic RFC 3986 normalization | Scheme/host case-insensitive; path/query/fragment compared exactly (no percent-decoding normalization) |
| IP | **Binary comparison** | `cert.IPAddresses[i].Equal(net.ParseIP(expected))` |
| Email | Local-part exact, domain case-insensitive | Split at `@`, compare local-part exactly, domain case-insensitive |

**SAN Comparison Details:**

```go
// SAN DNS: case-insensitive comparison
func matchSANDNS(cert *x509.Certificate, expected string) bool {
    for _, dns := range cert.DNSNames {
        if strings.EqualFold(dns, expected) {
            return true
        }
    }
    return false
}

// SAN IP: binary comparison (handles IPv4, IPv6, IPv4-mapped-IPv6)
func matchSANIP(cert *x509.Certificate, expected string) bool {
    expectedIP := net.ParseIP(expected)
    if expectedIP == nil {
        return false
    }
    for _, ip := range cert.IPAddresses {
        if ip.Equal(expectedIP) {
            return true
        }
    }
    return false
}

// SAN URI: basic RFC 3986 normalization
// Scheme and host are case-insensitive; path, query, fragment are compared exactly
func matchSANURI(cert *x509.Certificate, expected string) bool {
    expectedURL, err := url.Parse(expected)
    if err != nil {
        return false
    }
    for _, u := range cert.URIs {
        if uriEqual(u, expectedURL) {
            return true
        }
    }
    return false
}

func uriEqual(a, b *url.URL) bool {
    return strings.EqualFold(a.Scheme, b.Scheme) &&
           strings.EqualFold(a.Host, b.Host) &&
           a.Path == b.Path &&
           a.RawQuery == b.RawQuery &&
           a.Fragment == b.Fragment
}

// SAN Email: local-part exact, domain case-insensitive
// RFC 5321: local-part is case-sensitive (though many servers ignore case)
// For security, we compare local-part exactly, domain case-insensitively
func matchSANEmail(cert *x509.Certificate, expected string) bool {
    expParts := strings.SplitN(expected, "@", 2)
    if len(expParts) != 2 {
        return false
    }
    for _, email := range cert.EmailAddresses {
        certParts := strings.SplitN(email, "@", 2)
        if len(certParts) != 2 {
            continue
        }
        // Local-part: exact match (case-sensitive per RFC 5321)
        // Domain: case-insensitive
        if certParts[0] == expParts[0] &&
           strings.EqualFold(certParts[1], expParts[1]) {
            return true
        }
    }
    return false
}
```

**Note:** Wildcard matching is NOT supported for any SAN type.

### 3. OID Enforcement

- Policy OIDs provide additional assurance about certificate purpose
- EKU `ClientAuth` SHOULD be required for production deployments

### 4. Proxy Security

- When using reverse proxy, ensure proxy-OP channel is secure
- Strip certificate headers from external requests
- Validate proxy source (IP allowlist, mutual TLS between proxy and OP)

### 5. Token Binding

- Certificate-bound tokens prevent token theft/replay
- Resource servers MUST enforce binding when tokens include `cnf` claim
- Missing certificate when `cnf` claim is present MUST result in rejection

---

## Implementation Notes

### Compatibility with Existing Code

- Uses optional interfaces (`HasMTLSConfig`, `HasSelfSignedCertificate`)
- Existing `Client` and `Storage` implementations continue to work unchanged
- mTLS features are opt-in via configuration flags

### Certificate Propagation to Token Generation

To include the `cnf` claim in access tokens, the client certificate must be available during token generation. This is achieved by:

1. Storing the certificate thumbprint in the request context after authentication
2. Passing the thumbprint through the token request flow
3. Including the thumbprint in `AccessTokenClaims.Confirmation` during JWT creation

```go
// Example: Certificate thumbprint in context
type contextKey string
const CertThumbprintKey contextKey = "cert_thumbprint"

func WithCertThumbprint(ctx context.Context, thumbprint string) context.Context {
    return context.WithValue(ctx, CertThumbprintKey, thumbprint)
}

func CertThumbprintFromContext(ctx context.Context) (string, bool) {
    thumbprint, ok := ctx.Value(CertThumbprintKey).(string)
    return thumbprint, ok
}
```

### Error Handling

**Client Authentication Errors** (`invalid_client`):
- `"certificate chain validation failed"`
- `"policy OID validation failed"`
- `"EKU validation failed"`
- `"certificate subject does not match"`

**Resource Access Errors** (`invalid_token`):
- `"certificate binding mismatch"` - thumbprint doesn't match cnf claim
- `"certificate required for bound token"` - cnf present but no certificate

### Tracing

All validation functions include OpenTelemetry tracing:
- `ValidateTLSClientAuth`
- `ValidateSelfSignedTLSClientAuth`
- `ValidateCertificateChain`
- `ClientMTLSAuth`

---

## Test Plan

### Unit Tests

#### Certificate Extraction

| Test | Description |
|------|-------------|
| `TestClientCertificateFromRequest_TLS` | Extract certificate chain from TLS connection |
| `TestClientCertificateFromRequest_Header_Disabled` | Reject header extraction when `EnableProxyHeaders=false` |
| `TestClientCertificateFromRequest_Header_Enabled` | Extract from header when explicitly enabled |
| `TestClientCertificateFromRequest_Header_UntrustedIP` | Reject when source IP not in `TrustedProxyCIDRs` |
| `TestClientCertificateFromRequest_NoCert` | Return error when no certificate available |
| `TestParseCertificateHeader_PEMUrlencoded` | Parse URL-encoded PEM format |
| `TestParseCertificateHeader_PEMBase64` | Parse Base64-encoded PEM format |
| `TestParseCertificateHeader_DERBase64` | Parse Base64-encoded DER format |
| `TestParseCertificateHeader_Chain` | Parse multiple certificates (chain) from header |

#### Certificate Chain Validation

| Test | Description |
|------|-------------|
| `TestValidateCertificateChain_ValidCA` | Certificate signed by trusted CA passes |
| `TestValidateCertificateChain_UntrustedCA` | Certificate from untrusted CA rejected |
| `TestValidateCertificateChain_ExpiredCert` | Expired certificate rejected |
| `TestValidateCertificateChain_WithIntermediates` | Validation with intermediate certificates |
| `TestValidateCertificateChain_ClientTrustStore` | Client-specific Trust Store overrides global |

#### OID Validation

| Test | Description |
|------|-------------|
| `TestValidatePolicyOIDs_Match` | Certificate with required policy OID passes |
| `TestValidatePolicyOIDs_Missing` | Certificate without required OID rejected |
| `TestValidatePolicyOIDs_ClientSpecific` | Client-specific OID requirements validated |
| `TestValidateExtKeyUsage_ClientAuth` | ClientAuth EKU validation |
| `TestValidateExtKeyUsage_Missing` | Missing required EKU rejected |

#### Subject DN Comparison (RFC 4517)

| Test | Description |
|------|-------------|
| `TestSubjectDN_ExactMatch` | Full RDNSequence match passes |
| `TestSubjectDN_DifferentOrder` | Different RDN order rejected (not partial match) |
| `TestSubjectDN_PartialMatch_Rejected` | Partial component match rejected |
| `TestSubjectDN_CaseNormalization` | Attribute value case handling per RFC 4517 |
| `TestSubjectDN_MultiValuedRDN` | Multi-valued RDN comparison |
| `TestSubjectDN_WhitespaceNormalization` | Whitespace in attribute values |
| `TestSubjectDN_EscapedCharacters` | RFC 4514 escaped characters |

#### SAN Comparison

| Test | Description |
|------|-------------|
| `TestSANDNS_CaseInsensitive` | DNS comparison is case-insensitive |
| `TestSANURI_Normalized` | URI comparison uses RFC 3986 normalization |
| `TestSANIP_BinaryComparison_IPv4` | IPv4 binary comparison (not string) |
| `TestSANIP_BinaryComparison_IPv6` | IPv6 binary comparison (not string) |
| `TestSANIP_IPv4MappedIPv6` | IPv4-mapped IPv6 address handling |
| `TestSANEmail_CaseInsensitive` | Email comparison is case-insensitive |
| `TestSAN_NoWildcard` | Wildcard matching not supported |

#### Certificate Thumbprint

| Test | Description |
|------|-------------|
| `TestCalculateCertThumbprint` | SHA-256 base64url thumbprint calculation |
| `TestVerifyCertificateBinding_Match` | Thumbprint matches cnf claim |
| `TestVerifyCertificateBinding_Mismatch` | Thumbprint doesn't match cnf claim |

### Integration Tests

#### Token Endpoint

| Test | Description |
|------|-------------|
| `TestMTLS_TokenEndpoint_PKI` | PKI certificate authentication |
| `TestMTLS_TokenEndpoint_SelfSigned` | Self-signed certificate authentication |
| `TestMTLS_TokenEndpoint_ClientCredentials` | mTLS with Client Credentials flow |
| `TestMTLS_TokenEndpoint_RefreshToken` | mTLS with Refresh Token flow |
| `TestMTLS_TokenEndpoint_UntrustedCA_Rejected` | Untrusted CA rejected |

#### Certificate-Bound Tokens

| Test | Description |
|------|-------------|
| `TestMTLS_CertificateBoundToken_JWT` | JWT with cnf claim generated |
| `TestMTLS_CertificateBoundToken_Opaque` | Opaque token with binding stored |
| `TestMTLS_ClientOptIn_BindingEnabled` | Client-level binding opt-in works |

#### Resource Access (Introspection/UserInfo)

| Test | Description |
|------|-------------|
| `TestMTLS_Introspection_ValidBinding` | cnf verification passes |
| `TestMTLS_Introspection_InvalidBinding` | cnf mismatch returns `invalid_token` |
| `TestMTLS_Introspection_MissingCert` | Missing cert for bound token returns error |
| `TestMTLS_UserInfo_ValidBinding` | Certificate binding verified |
| `TestMTLS_UserInfo_InvalidBinding` | Binding mismatch rejected |

#### Fail-Closed Behavior

| Test | Description |
|------|-------------|
| `TestMTLS_FailClosed_MissingConfig` | mTLS request fails when config missing |
| `TestMTLS_FailClosed_EmptyTrustStore` | Empty trust store rejects all certs |
| `TestMTLS_FailClosed_InvalidHeaderFormat` | Invalid header format rejected |
| `TestMTLS_Config_ProxyHeadersWithoutCIDRs` | Config validation fails if EnableProxyHeaders=true but TrustedProxyCIDRs empty |
| `TestMTLS_Config_ProxyHeadersWithoutHeader` | Config validation fails if EnableProxyHeaders=true but CertificateHeader empty |
| `TestMTLS_Config_ProxyHeadersWithoutFormat` | Config validation fails if EnableProxyHeaders=true but CertificateHeaderFormat empty |
| `TestMTLS_Proxy_UntrustedIP_Rejected` | Request from IP outside TrustedProxyCIDRs rejected (no fallback to TLS) |
| `TestMTLS_Proxy_TrustedIP_HeaderUsed` | Request from trusted IP uses header (not r.TLS.PeerCertificates) |

#### Discovery

| Test | Description |
|------|-------------|
| `TestMTLS_Discovery_AuthMethods` | mTLS auth methods in discovery |
| `TestMTLS_Discovery_BoundTokens` | `tls_client_certificate_bound_access_tokens` |
| `TestMTLS_Discovery_EndpointAliases` | `mtls_endpoint_aliases` if configured |

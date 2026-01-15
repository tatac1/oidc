# RFC 8705 Mutual-TLS - API Reference

This document provides the complete API reference for the mTLS (Mutual-TLS) client authentication implementation in the ZITADEL OIDC library.

## Table of Contents

1. [Constants](#constants)
2. [Configuration Types](#configuration-types)
3. [Token Types](#token-types)
4. [Interfaces](#interfaces)
5. [Functions](#functions)
6. [Discovery Configuration](#discovery-configuration)

---

## Constants

### AuthMethod Constants

**Location:** `pkg/oidc/discovery.go`

```go
const (
    // Existing authentication methods
    AuthMethodBasic         AuthMethod = "client_secret_basic"
    AuthMethodPost          AuthMethod = "client_secret_post"
    AuthMethodNone          AuthMethod = "none"
    AuthMethodPrivateKeyJWT AuthMethod = "private_key_jwt"

    // New mTLS authentication methods (RFC 8705)
    AuthMethodTLSClientAuth           AuthMethod = "tls_client_auth"
    AuthMethodSelfSignedTLSClientAuth AuthMethod = "self_signed_tls_client_auth"
)
```

| Constant | Value | Description |
|----------|-------|-------------|
| `AuthMethodTLSClientAuth` | `"tls_client_auth"` | PKI-based mutual TLS authentication |
| `AuthMethodSelfSignedTLSClientAuth` | `"self_signed_tls_client_auth"` | Self-signed certificate authentication |

---

## Configuration Types

### MTLSConfig

**Location:** `pkg/op/mtls.go`

Global configuration for mTLS authentication applied to all clients.

```go
type MTLSConfig struct {
    // TrustStore is the pool of trusted CA certificates.
    // Used for validating client certificate chains in tls_client_auth mode.
    TrustStore *x509.CertPool

    // RequiredPolicyOIDs specifies certificate policy OIDs that must be present.
    // Empty slice skips policy OID validation.
    RequiredPolicyOIDs []asn1.ObjectIdentifier

    // RequiredEKUs specifies Extended Key Usages that must be present.
    // Empty slice skips EKU validation.
    // Recommended: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
    RequiredEKUs []x509.ExtKeyUsage

    // EnableProxyHeaders MUST be explicitly set to true to enable header-based
    // certificate extraction. Default: false (disabled).
    // WARNING: Enabling this breaks Proof-of-Possession guarantees.
    // Only enable when proxy-OP channel is completely trusted.
    EnableProxyHeaders bool

    // CertificateHeader is the HTTP header name for certificate forwarding
    // from reverse proxies. Required when EnableProxyHeaders is true.
    // No default value - must be explicitly specified.
    CertificateHeader string

    // CertificateHeaderFormat specifies how the certificate is encoded in the header.
    // Supported values: "pem-urlencoded", "pem-base64", "der-base64", "xfcc"
    // Required when EnableProxyHeaders is true - no auto-detection by default.
    CertificateHeaderFormat string

    // TrustedProxyCIDRs specifies CIDR ranges of trusted proxy IPs.
    // REQUIRED when EnableProxyHeaders=true (fail-closed policy).
    // Requests from IPs outside these ranges are rejected.
    TrustedProxyCIDRs []string
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `TrustStore` | `*x509.CertPool` | Yes (for tls_client_auth) | Pool of trusted CA certificates |
| `RequiredPolicyOIDs` | `[]asn1.ObjectIdentifier` | No | Policy OIDs required in certificates |
| `RequiredEKUs` | `[]x509.ExtKeyUsage` | No | Extended Key Usages required |
| `EnableProxyHeaders` | `bool` | No | Enable header-based cert extraction (default: false) |
| `CertificateHeader` | `string` | Cond. | Header name (required if EnableProxyHeaders=true) |
| `CertificateHeaderFormat` | `string` | Cond. | Encoding format (required if EnableProxyHeaders=true) |
| `TrustedProxyCIDRs` | `[]string` | Cond. | CIDR ranges of trusted proxy IPs (**required** if EnableProxyHeaders=true) |

**Example:**

```go
// Direct TLS connection (recommended - maintains Proof-of-Possession)
config := &op.MTLSConfig{
    TrustStore: loadTrustedCAs(),
    RequiredPolicyOIDs: []asn1.ObjectIdentifier{
        {2, 16, 840, 1, 101, 3, 2, 1, 3, 13}, // Example policy OID
    },
    RequiredEKUs: []x509.ExtKeyUsage{
        x509.ExtKeyUsageClientAuth,
    },
}

// With reverse proxy (WARNING: breaks Proof-of-Possession)
configWithProxy := &op.MTLSConfig{
    TrustStore: loadTrustedCAs(),
    RequiredEKUs: []x509.ExtKeyUsage{
        x509.ExtKeyUsageClientAuth,
    },
    // Explicit opt-in required
    EnableProxyHeaders:      true,
    CertificateHeader:       "X-Client-Cert",
    CertificateHeaderFormat: "pem-urlencoded",
    TrustedProxyCIDRs:       []string{"10.0.0.0/8", "172.16.0.0/12"},
}
```

---

### MTLSClientConfig

**Location:** `pkg/op/mtls.go`

Client-specific mTLS configuration for the `tls_client_auth` method.

```go
type MTLSClientConfig struct {
    // Client identifier validation (exactly one must be set)
    SubjectDN string // RFC 4514 format Distinguished Name
    SANDNS    string // Subject Alternative Name: DNS
    SANURI    string // Subject Alternative Name: URI
    SANIP     string // Subject Alternative Name: IP Address
    SANEmail  string // Subject Alternative Name: Email (rfc822Name)

    // ClientTrustStore overrides the global TrustStore for this client.
    // If nil, the global TrustStore is used.
    ClientTrustStore *x509.CertPool

    // RequiredPolicyOIDs specifies additional policy OIDs required for this client.
    // Validated in addition to global RequiredPolicyOIDs.
    RequiredPolicyOIDs []asn1.ObjectIdentifier

    // RequiredEKUs specifies additional EKUs required for this client.
    // Validated in addition to global RequiredEKUs.
    RequiredEKUs []x509.ExtKeyUsage

    // TLSClientCertificateBoundAccessTokens indicates whether this client
    // requests certificate-bound access tokens (RFC 8705 Section 3.4).
    // Provider support is still required; if the provider does not support
    // certificate-bound tokens, this flag is ignored (or treated as invalid configuration).
    TLSClientCertificateBoundAccessTokens bool
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `SubjectDN` | `string` | One of identifier fields | RFC 4514 Distinguished Name (see note below) |
| `SANDNS` | `string` | One of identifier fields | DNS name from SAN |
| `SANURI` | `string` | One of identifier fields | URI from SAN |
| `SANIP` | `string` | One of identifier fields | IP address from SAN |
| `SANEmail` | `string` | One of identifier fields | Email from SAN |
| `ClientTrustStore` | `*x509.CertPool` | No | Override global Trust Store |
| `RequiredPolicyOIDs` | `[]asn1.ObjectIdentifier` | No | Additional required Policy OIDs |
| `RequiredEKUs` | `[]x509.ExtKeyUsage` | No | Additional required EKUs |
| `TLSClientCertificateBoundAccessTokens` | `bool` | No | Request certificate-bound tokens (RFC 8705 §3.4) |

**Example:**

```go
// Client identified by Subject DN
clientConfig := &op.MTLSClientConfig{
    SubjectDN: "CN=client.example.com,O=Example Inc,C=US",
}

// Client identified by SAN DNS
clientConfig := &op.MTLSClientConfig{
    SANDNS: "client.example.com",
}

// Client with specific Trust Store
clientConfig := &op.MTLSClientConfig{
    SANDNS:           "client.example.com",
    ClientTrustStore: loadClientSpecificCAs(),
    RequiredPolicyOIDs: []asn1.ObjectIdentifier{
        {1, 2, 3, 4, 5}, // Client-specific policy
    },
}
```

**Note on Subject DN Comparison:**

Subject DNs MUST be compared using RFC 4517 `distinguishedNameMatch` semantics for the **entire DN**, not partial component matching. Go's `x509.Certificate.Subject.String()` does NOT produce RFC 4514 compliant output.

**Implementation Requirements:**
- Parse expected DN string (RFC 4514 format) into RDNSequence
- Extract certificate's Subject as RDNSequence
- Compare RDNSequences for structural equality (same number of RDNs, same order)
- Apply appropriate matching rules per attribute type

**Recommended:** Use `github.com/go-ldap/ldap/v3` for RFC 4514 DN parsing, but implement RFC 4517 `distinguishedNameMatch` comparison yourself (go-ldap does not provide matching-rule semantics out of the box). See the Technical Specification ([mtls-specification.md](./mtls-specification.md#2-subject-dn-comparison)) for implementation details.

---

## Token Types

### Confirmation

**Location:** `pkg/oidc/token.go`

RFC 8705 confirmation claim structure for certificate-bound tokens.

```go
type Confirmation struct {
    // X509CertificateSHA256Thumbprint is the base64url-encoded SHA-256 hash
    // of the DER-encoded X.509 certificate.
    X509CertificateSHA256Thumbprint string `json:"x5t#S256,omitempty"`
}
```

**JSON Representation:**

```json
{
  "cnf": {
    "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
  }
}
```

**Usage in Access Token:**

The existing `AccessTokenClaims` struct will be extended:

```go
type AccessTokenClaims struct {
    TokenClaims
    Scopes       SpaceDelimitedArray `json:"scope,omitempty"`
    Confirmation *Confirmation       `json:"cnf,omitempty"` // NEW: Certificate binding
    Claims       map[string]any      `json:"-"`
}
```

**Usage in Introspection Response:**

The existing `IntrospectionResponse` struct will be extended:

```go
type IntrospectionResponse struct {
    // ... existing fields ...
    Confirmation *Confirmation `json:"cnf,omitempty"` // NEW: Certificate binding
}
```

---

## Interfaces

### HasMTLSConfig

**Location:** `pkg/op/mtls.go`

Optional interface for clients supporting PKI-based mTLS authentication.

```go
type HasMTLSConfig interface {
    Client
    // GetMTLSConfig returns the client's mTLS configuration.
    // Returns nil if the client does not use tls_client_auth.
    GetMTLSConfig() *MTLSClientConfig
}
```

**Implementation Example:**

```go
type MyClient struct {
    // ... other fields ...
    mtlsConfig *op.MTLSClientConfig
}

func (c *MyClient) GetMTLSConfig() *op.MTLSClientConfig {
    return c.mtlsConfig
}
```

---

### HasSelfSignedCertificate

**Location:** `pkg/op/mtls.go`

Optional interface for clients using self-signed certificate authentication.

```go
type HasSelfSignedCertificate interface {
    Client
    // GetRegisteredCertificates returns PEM-encoded certificates
    // that are registered for this client.
    GetRegisteredCertificates() []string
}
```

**Implementation Example:**

```go
type MyClient struct {
    // ... other fields ...
    registeredCerts []string // PEM-encoded certificates
}

func (c *MyClient) GetRegisteredCertificates() []string {
    return c.registeredCerts
}
```

---

### MTLSProvider

**Location:** `pkg/op/mtls.go`

Interface for providers supporting mTLS functionality.

```go
type MTLSProvider interface {
    // GetMTLSConfig returns the global mTLS configuration.
    GetMTLSConfig() *MTLSConfig

    // AuthMethodTLSClientAuthSupported returns true if tls_client_auth is enabled.
    AuthMethodTLSClientAuthSupported() bool

    // AuthMethodSelfSignedTLSClientAuthSupported returns true if
    // self_signed_tls_client_auth is enabled.
    AuthMethodSelfSignedTLSClientAuthSupported() bool

    // TLSClientCertificateBoundAccessTokensSupported returns true if
    // certificate-bound access tokens are enabled.
    TLSClientCertificateBoundAccessTokensSupported() bool
}
```

---

## Functions

### Certificate Extraction

#### ClientCertificateFromRequest

**Location:** `pkg/op/mtls.go`

Extracts client certificate chain from HTTP request.

```go
func ClientCertificateFromRequest(r *http.Request, config *MTLSConfig) ([]*x509.Certificate, error)
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `r` | `*http.Request` | HTTP request |
| `config` | `*MTLSConfig` | mTLS configuration |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `certs` | `[]*x509.Certificate` | Certificate chain (leaf first, then intermediates) |
| `err` | `error` | Error if no certificate found |

**Extraction Logic:**
- If `EnableProxyHeaders=true`:
  - The request MUST originate from a trusted proxy (`TrustedProxyCIDRs`) and MUST contain a valid proxy header.
  - If either check fails, return an error (fail-closed; no fallback to `r.TLS.PeerCertificates`).
- If `EnableProxyHeaders=false`:
  - Use the TLS peer certificate chain from `r.TLS.PeerCertificates` (direct mTLS).

**Notes:**
- The first certificate in the returned slice is always the leaf (client) certificate
- Intermediate certificates follow in order toward the root
- For proxy headers, chain extraction depends on header format (some proxies only send leaf)

---

### Certificate Validation

#### ValidateCertificateChain

**Location:** `pkg/op/mtls.go`

Validates certificate chain against Trust Store.

```go
func ValidateCertificateChain(
    certs []*x509.Certificate,
    globalConfig *MTLSConfig,
    clientConfig *MTLSClientConfig,
) error
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `certs` | `[]*x509.Certificate` | Certificate chain (leaf first, then intermediates) |
| `globalConfig` | `*MTLSConfig` | Global mTLS configuration |
| `clientConfig` | `*MTLSClientConfig` | Client-specific configuration (may be nil) |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `err` | `error` | Validation error or nil |

**Behavior:**
- Uses `certs[0]` as the leaf certificate to validate
- Uses `certs[1:]` as intermediate certificates (added to verification pool)
- Trust Store (global or client-specific) provides root CA certificates

---

#### ValidatePolicyOIDs

**Location:** `pkg/op/mtls.go`

Validates certificate policy OIDs.

```go
func ValidatePolicyOIDs(
    cert *x509.Certificate,
    requiredOIDs []asn1.ObjectIdentifier,
) error
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cert` | `*x509.Certificate` | Certificate to validate |
| `requiredOIDs` | `[]asn1.ObjectIdentifier` | Required policy OIDs |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `err` | `error` | Validation error or nil |

---

#### ValidateExtKeyUsage

**Location:** `pkg/op/mtls.go`

Validates certificate Extended Key Usage.

```go
func ValidateExtKeyUsage(
    cert *x509.Certificate,
    requiredEKUs []x509.ExtKeyUsage,
) error
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cert` | `*x509.Certificate` | Certificate to validate |
| `requiredEKUs` | `[]x509.ExtKeyUsage` | Required EKUs |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `err` | `error` | Validation error or nil |

---

#### ValidateClientIdentifier

**Location:** `pkg/op/mtls.go`

Validates certificate Subject DN or SAN matches client configuration.

```go
func ValidateClientIdentifier(
    cert *x509.Certificate,
    clientConfig *MTLSClientConfig,
) error
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cert` | `*x509.Certificate` | Certificate to validate |
| `clientConfig` | `*MTLSClientConfig` | Client configuration with identifier |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `err` | `error` | Validation error or nil |

---

### Integrated Validation Functions

#### ValidateTLSClientAuth

**Location:** `pkg/op/mtls.go`

Complete validation for `tls_client_auth` method.

```go
func ValidateTLSClientAuth(
    ctx context.Context,
    cert *x509.Certificate,
    globalConfig *MTLSConfig,
    client HasMTLSConfig,
) error
```

**Validation Steps:**
1. CA Chain validation
2. Global Policy OID validation
3. Client-specific Policy OID validation
4. Global EKU validation
5. Client-specific EKU validation
6. Client identifier (Subject DN/SAN) validation

---

#### ValidateSelfSignedTLSClientAuth

**Location:** `pkg/op/mtls.go`

Complete validation for `self_signed_tls_client_auth` method.

```go
func ValidateSelfSignedTLSClientAuth(
    ctx context.Context,
    cert *x509.Certificate,
    client HasSelfSignedCertificate,
) error
```

**Validation Steps:**
1. Calculate SHA-256 thumbprint of presented certificate
2. Compare against all registered certificates
3. Return success if any match found

---

### Certificate Thumbprint

#### CalculateCertThumbprint

**Location:** `pkg/crypto/cert.go`

Calculates SHA-256 thumbprint for certificate binding.

```go
func CalculateCertThumbprint(cert *x509.Certificate) string
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cert` | `*x509.Certificate` | Certificate |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `thumbprint` | `string` | Base64url-encoded SHA-256 hash |

**Example:**

```go
cert := extractCertificate(r)
thumbprint := crypto.CalculateCertThumbprint(cert)
// thumbprint = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
```

---

#### VerifyCertificateBinding

**Location:** `pkg/crypto/cert.go`

Verifies certificate matches `cnf` claim thumbprint.

```go
func VerifyCertificateBinding(cert *x509.Certificate, cnf *oidc.Confirmation) error
```

**Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cert` | `*x509.Certificate` | Certificate to verify |
| `cnf` | `*oidc.Confirmation` | Confirmation claim from token |

**Returns:**

| Return | Type | Description |
|--------|------|-------------|
| `err` | `error` | Error if binding verification fails |

---

## Discovery Configuration

### DiscoveryConfiguration Extensions

**Location:** `pkg/oidc/discovery.go`

```go
type DiscoveryConfiguration struct {
    // ... existing fields ...

    // TLSClientCertificateBoundAccessTokens indicates support for
    // certificate-bound access tokens.
    TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`

    // MTLSEndpointAliases provides alternative endpoints for mTLS connections.
    MTLSEndpointAliases *MTLSEndpointAliases `json:"mtls_endpoint_aliases,omitempty"`
}

type MTLSEndpointAliases struct {
    TokenEndpoint         string `json:"token_endpoint,omitempty"`
    IntrospectionEndpoint string `json:"introspection_endpoint,omitempty"`
    RevocationEndpoint    string `json:"revocation_endpoint,omitempty"`
    UserinfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
}
```

### Provider Config Extensions

**Location:** `pkg/op/op.go`

```go
type Config struct {
    // ... existing fields ...

    // MTLSConfig is the global mTLS configuration.
    MTLSConfig *MTLSConfig

    // AuthMethodTLSClientAuth enables tls_client_auth authentication.
    AuthMethodTLSClientAuth bool

    // AuthMethodSelfSignedTLSClientAuth enables self_signed_tls_client_auth.
    AuthMethodSelfSignedTLSClientAuth bool

    // TLSClientCertificateBoundAccessTokens enables certificate-bound tokens.
    TLSClientCertificateBoundAccessTokens bool

    // MTLSEndpointAliases provides alternative endpoints for mTLS connections.
    MTLSEndpointAliases *MTLSEndpointAliases
}
```

### Example: MTLSEndpointAliases

```go
cfg := &op.Config{
    MTLSConfig: &op.MTLSConfig{
        TrustStore: yourCAPool,
    },
    AuthMethodTLSClientAuth:               true,
    AuthMethodSelfSignedTLSClientAuth:     true,
    TLSClientCertificateBoundAccessTokens: true,
    MTLSEndpointAliases: &oidc.MTLSEndpointAliases{
        TokenEndpoint:         "https://mtls.example.com/oauth/token",
        IntrospectionEndpoint: "https://mtls.example.com/oauth/introspect",
        RevocationEndpoint:    "https://mtls.example.com/revoke",
        UserinfoEndpoint:      "https://mtls.example.com/userinfo",
    },
}
```

---

## Error Handling

### Client Authentication Errors (`invalid_client`)

Errors during client authentication at token endpoint use `invalid_client`:

| Error Message | Cause |
|---------------|-------|
| `"certificate chain validation failed"` | Certificate not trusted by CA |
| `"policy OID validation failed"` | Required policy OID missing |
| `"client policy OID validation failed"` | Client-specific policy OID missing |
| `"EKU validation failed"` | Required Extended Key Usage missing |
| `"client EKU validation failed"` | Client-specific EKU missing |
| `"certificate subject does not match"` | Subject DN/SAN mismatch |
| `"no matching registered certificate"` | Self-signed cert not registered |
| `"no client certificate provided"` | Certificate not in request |

### Resource Access Errors (`invalid_token`)

Errors during resource access (introspection, userinfo) when verifying certificate binding use `invalid_token`:

| Error Message | Cause |
|---------------|-------|
| `"certificate binding mismatch"` | Certificate thumbprint doesn't match `cnf.x5t#S256` |
| `"certificate required for bound token"` | Token has `cnf` claim but no certificate presented |

**Note:** Per RFC 8705 Section 3 (and RFC 6750), resource servers MUST reject requests when certificate binding verification fails. The appropriate error for resource access is `invalid_token` (not `invalid_client`) as the token itself is invalid for use without the correct certificate.

---

## Usage Examples

### Configuring mTLS Provider

```go
func NewProvider() (op.OpenIDProvider, error) {
    // Load trusted CAs
    trustStore := x509.NewCertPool()
    caPEM, _ := os.ReadFile("ca-cert.pem")
    trustStore.AppendCertsFromPEM(caPEM)

    config := &op.Config{
        // ... other config ...
        MTLSConfig: &op.MTLSConfig{
            TrustStore: trustStore,
            RequiredEKUs: []x509.ExtKeyUsage{
                x509.ExtKeyUsageClientAuth,
            },
            // Note: Proxy headers disabled by default (direct TLS recommended)
            // To enable proxy headers, set:
            // EnableProxyHeaders:      true,
            // CertificateHeader:       "X-Client-Cert",
            // CertificateHeaderFormat: "pem-urlencoded",
            // TrustedProxyCIDRs:       []string{"10.0.0.0/8"},
        },
        AuthMethodTLSClientAuth:               true,
        AuthMethodSelfSignedTLSClientAuth:     true,
        TLSClientCertificateBoundAccessTokens: true,
    }

    return op.NewOpenIDProvider(config, storage)
}
```

### Implementing Client with mTLS

```go
type MyClient struct {
    id         string
    authMethod oidc.AuthMethod
    mtlsConfig *op.MTLSClientConfig
    selfSignedCerts []string
}

// For tls_client_auth
func (c *MyClient) GetMTLSConfig() *op.MTLSClientConfig {
    if c.authMethod != oidc.AuthMethodTLSClientAuth {
        return nil
    }
    return c.mtlsConfig
}

// For self_signed_tls_client_auth
func (c *MyClient) GetRegisteredCertificates() []string {
    if c.authMethod != oidc.AuthMethodSelfSignedTLSClientAuth {
        return nil
    }
    return c.selfSignedCerts
}
```

### Verifying Certificate-Bound Token at Resource Server

```go
func ResourceHandler(w http.ResponseWriter, r *http.Request) {
    // Extract access token
    token := extractBearerToken(r)

    // Introspect token
    introspection, _ := introspectToken(token)

    // If token has cnf claim, verify binding
    if introspection.Confirmation != nil {
        certs, err := op.ClientCertificateFromRequest(r, mtlsConfig)
        if err != nil || len(certs) == 0 {
            // invalid_token: certificate required for bound token
            http.Error(w, "certificate required", http.StatusUnauthorized)
            return
        }

        // Verify leaf certificate binding
        err = crypto.VerifyCertificateBinding(certs[0], introspection.Confirmation)
        if err != nil {
            // invalid_token: certificate binding mismatch
            http.Error(w, "certificate binding mismatch", http.StatusUnauthorized)
            return
        }
    }

    // Process request...
}
```

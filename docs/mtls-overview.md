# RFC 8705 mTLS Client Authentication - Overview

This document provides a high-level overview of the RFC 8705 mTLS implementation for PR review.

## What is RFC 8705?

[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html) defines OAuth 2.0 Mutual-TLS (mTLS) Client Authentication and Certificate-Bound Access Tokens. It provides:

1. **Client Authentication** - Authenticate clients using X.509 certificates instead of shared secrets
2. **Token Binding** - Bind access tokens to client certificates, preventing token theft/replay

## Features Implemented

### Client Authentication Methods

| Method | Description | Use Case |
|--------|-------------|----------|
| `tls_client_auth` | PKI-based authentication with CA validation | Enterprise environments with PKI infrastructure |
| `self_signed_tls_client_auth` | Self-signed certificate matching | Simpler deployments without PKI |

### Certificate-Bound Access Tokens

Access tokens include a `cnf` (confirmation) claim with the certificate's SHA-256 thumbprint:

```json
{
  "iss": "https://idp.example.com",
  "sub": "user123",
  "cnf": {
    "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"
  }
}
```

Resource servers verify the token is used with the same certificate.

## Quick Start

### 1. Provider Configuration

```go
config := &op.Config{
    // Enable mTLS authentication methods
    AuthMethodTLSClientAuth:               true,
    AuthMethodSelfSignedTLSClientAuth:     true,
    TLSClientCertificateBoundAccessTokens: true,

    // Configure Trust Store
    MTLSConfig: &op.MTLSConfig{
        TrustStore:   loadTrustedCAs(),  // Your CA certificates
        RequiredEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
    },

    // Optional: advertise dedicated mTLS endpoints in discovery
    MTLSEndpointAliases: &oidc.MTLSEndpointAliases{
        TokenEndpoint:         "https://mtls.example.com/oauth/token",
        IntrospectionEndpoint: "https://mtls.example.com/oauth/introspect",
        RevocationEndpoint:    "https://mtls.example.com/revoke",
        UserinfoEndpoint:      "https://mtls.example.com/userinfo",
    },
}
```

### 2. Client Implementation

Implement optional interfaces on your Client type:

```go
// For tls_client_auth (PKI)
type HasMTLSConfig interface {
    Client
    GetMTLSConfig() *MTLSClientConfig
}

// For self_signed_tls_client_auth
type HasSelfSignedCertificate interface {
    Client
    GetRegisteredCertificates() []string
}
```

### 3. Client Registration

```go
// PKI-based client (tls_client_auth)
client := &MyClient{
    AuthMethod: oidc.AuthMethodTLSClientAuth,
    MTLSConfig: &op.MTLSClientConfig{
        SubjectDN: "CN=client.example.com,O=Example Inc,C=US",
    },
}

// Self-signed client (self_signed_tls_client_auth)
client := &MyClient{
    AuthMethod: oidc.AuthMethodSelfSignedTLSClientAuth,
    RegisteredCerts: []string{clientCertPEM},
}
```

## Design Principles

### Backward Compatibility

- Uses **optional interfaces** - existing `Client` and `Storage` implementations continue to work
- mTLS features are **opt-in** via configuration flags
- No breaking changes to existing API

### Security by Default

- Proxy header extraction is **disabled by default**
- If you enable proxy header extraction, it becomes a strict (fail-closed) mode:
  - `EnableProxyHeaders=true` requires `CertificateHeader`, `CertificateHeaderFormat`, and non-empty `TrustedProxyCIDRs`
  - Requests from outside `TrustedProxyCIDRs` are rejected (no fallback to direct TLS cert extraction)
- Trust Store must be explicitly configured
- RFC 4517 compliant Subject DN comparison (full DN match, not partial)

### RFC Compliance

- Follows RFC 8705 strictly
- Uses RFC 4517 `distinguishedNameMatch` for Subject DN comparison
- Supports all identifier types: Subject DN, SAN DNS/URI/IP/Email

## File Structure

| File | Description |
|------|-------------|
| `docs/mtls-specification.md` | Full technical specification |
| `docs/mtls-api-reference.md` | Complete API reference |
| `pkg/op/mtls.go` | Core implementation (planned) |
| `pkg/crypto/cert.go` | Certificate utilities (planned) |
| `pkg/oidc/discovery.go` | AuthMethod constants (planned) |
| `pkg/oidc/token.go` | Confirmation claim struct (planned) |

## Testing

The test plan includes 50+ test cases covering:

- Certificate extraction (TLS and proxy header)
- CA chain validation
- OID/EKU validation
- Subject DN/SAN comparison (RFC compliant)
- Certificate-bound token generation and verification
- Error handling (invalid_client vs invalid_token)

See [mtls-specification.md](./mtls-specification.md#test-plan) for the complete test plan.

## Related Documents

- [Technical Specification](./mtls-specification.md) - Detailed design and RFC compliance
- [API Reference](./mtls-api-reference.md) - Complete API documentation
- [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html) - The specification itself

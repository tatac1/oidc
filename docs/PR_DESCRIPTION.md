# Pull Request: RFC 8705 mTLS Client Authentication

## PR Title

```
feat: add RFC 8705 mTLS client authentication and certificate-bound access tokens
```

---

## PR Description

### Summary

Add support for RFC 8705 OAuth 2.0 Mutual-TLS (mTLS) Client Authentication and Certificate-Bound Access Tokens.

**Key Features:**
- `tls_client_auth` - PKI-based client authentication with CA chain validation
- `self_signed_tls_client_auth` - Self-signed certificate authentication
- Certificate-Bound Access Tokens with `cnf` claim (`x5t#S256` thumbprint)
- Introspection/UserInfo certificate binding verification
- Discovery metadata support

### Motivation

mTLS client authentication provides stronger security than shared secrets:
- Client certificates prove possession of a private key
- Certificate-bound tokens prevent token theft and replay attacks
- Required for high-security environments (financial services, healthcare)

Related: Implements [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)

### Changes

**New Files:**
- `pkg/op/mtls.go` - mTLS authentication core implementation
- `pkg/crypto/cert.go` - Certificate utilities (thumbprint calculation)

**Modified Files:**
- `pkg/oidc/discovery.go` - Add `AuthMethodTLSClientAuth`, `AuthMethodSelfSignedTLSClientAuth` constants
- `pkg/oidc/token.go` - Add `Confirmation` struct for `cnf` claim
- `pkg/oidc/introspection.go` - Add `Confirmation` field
- `pkg/op/op.go` - Add mTLS configuration to `Config`
- `pkg/op/discovery.go` - Output mTLS settings in Discovery
- `pkg/op/token_*.go` - Integrate mTLS authentication in token endpoints

### Design Decisions

1. **Optional Interfaces** - Uses `HasMTLSConfig` and `HasSelfSignedCertificate` interfaces so existing implementations are unaffected

2. **Security by Default** - Proxy header extraction disabled by default (breaks Proof-of-Possession)

3. **RFC 4517 Subject DN Comparison** - Full DN match using `distinguishedNameMatch` semantics, not partial component matching

4. **Error Semantics** - `invalid_client` for authentication failures, `invalid_token` for resource access binding failures (per RFC)

### Documentation

- [Overview](docs/mtls-overview.md) - Quick start guide
- [Technical Specification](docs/mtls-specification.md) - Detailed design and RFC compliance
- [API Reference](docs/mtls-api-reference.md) - Complete API documentation

### Breaking Changes

None. All changes are additive and backward compatible.

### Test Plan

50+ test cases covering:
- Certificate extraction (TLS connection and proxy header)
- CA chain validation with intermediates
- Policy OID and EKU validation
- Subject DN comparison (RFC 4517 compliant)
- SAN comparison (DNS, URI, IP, Email)
- Certificate-bound token generation
- Introspection/UserInfo binding verification
- Error handling

See [Test Plan](docs/mtls-specification.md#test-plan) for full details.

### Checklist

- [ ] Code follows existing patterns in the codebase
- [ ] All tests pass
- [ ] Documentation is complete
- [ ] No breaking changes to existing API

---

## Commit Message Template

```
feat: add RFC 8705 mTLS client authentication and certificate-bound access tokens

Implement OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705):
- tls_client_auth (PKI-based) authentication method
- self_signed_tls_client_auth authentication method
- Certificate-Bound Access Tokens with cnf claim
- Introspection/UserInfo certificate binding verification
- Discovery metadata for mTLS support

Uses optional interfaces for backward compatibility. Existing Client and
Storage implementations continue to work without changes.

Documentation:
- docs/mtls-overview.md - Quick start
- docs/mtls-specification.md - Technical specification
- docs/mtls-api-reference.md - API reference

Co-Authored-By: Claude Opus 4.5 <noreply@anthropic.com>
```

---

## GitHub Issue Template (Optional)

If you want to create a GitHub Issue first as a proposal:

**Title:** `feat: RFC 8705 mTLS Client Authentication Support`

**Labels:** `enhancement`

**Body:**

```markdown
## Feature Request

### Is your feature request related to a problem?

Yes. Currently, the library only supports client authentication via shared secrets (`client_secret_basic`, `client_secret_post`) and private key JWT (`private_key_jwt`). For high-security environments, certificate-based authentication is required.

### Describe the solution you'd like

Implement RFC 8705 OAuth 2.0 Mutual-TLS Client Authentication:

1. **`tls_client_auth`** - PKI-based authentication with CA chain validation
2. **`self_signed_tls_client_auth`** - Self-signed certificate authentication
3. **Certificate-Bound Access Tokens** - Bind tokens to client certificates via `cnf` claim

### Additional context

- RFC 8705: https://www.rfc-editor.org/rfc/rfc8705.html
- Required for financial services (Open Banking), healthcare (FHIR), and other regulated industries
- Proposed implementation uses optional interfaces for backward compatibility
```

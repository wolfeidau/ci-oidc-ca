# End-to-End Testing Plan for ci-oidc-ca Service

> **Note**: This document has been updated to reflect the refactored architecture where business logic has been moved from `cmd/server/main.go` to the `internal/server` package. All test files should be created in `internal/server/` rather than `cmd/server/`.

## Overview

This document outlines a comprehensive testing strategy for the ci-oidc-ca HTTP handlers and middleware. The service issues short-lived mTLS certificates to CI/CD systems based on OIDC token validation, requiring thorough testing of authentication, certificate issuance, and error handling paths.

### Testing Objectives

1. **Verify HTTP endpoint behavior** - Ensure all handlers return correct responses for valid and invalid inputs
2. **Validate OIDC authentication** - Test token validation, trust policy enforcement, and claims extraction
3. **Test certificate issuance** - Verify certificates contain correct claims, expiration, and cryptographic properties
4. **Ensure middleware functionality** - Test logging, panic recovery, and authentication middleware
5. **Integration testing** - Validate end-to-end flows from token presentation to certificate delivery

### Scope

- **In scope**: HTTP handlers, middleware, OIDC validation, CA operations with LocalSigner
- **Out of scope**: AWS KMS integration tests (use mocks), production deployment testing, load testing

---

## Current State Analysis

### Existing Test Coverage

The project currently has minimal test coverage:

- **Test files**: 1 (`pkg/signer/local_test.go`)
- **Test framework**: `testify/require` (v1.11.1)
- **Coverage**: 14.5% overall, 51.1% for signer package
- **Tested components**: LocalSigner implementation only

**Test patterns observed:**
- Uses `testify/require` for assertions
- Uses `t.TempDir()` for temporary file creation
- Tests both success and error paths
- Uses `slog` with error-level logging in tests

### Missing Test Coverage

Critical gaps in testing:

- ❌ No tests for HTTP handlers (`cmd/server/main.go`)
- ❌ No tests for OIDC middleware (`pkg/auth/oidc.go`)
- ❌ No tests for CA operations (`pkg/ca/ca.go`)
- ❌ No tests for KMS signer (`pkg/signer/kms.go`)
- ❌ No integration tests for end-to-end flows
- ❌ No test utilities or mocks for dependencies

---

## Handler Functionality Requiring Tests

### Public Endpoints

#### GET /health
**Location**: `cmd/server/main.go:225-231`

**Functionality**:
- Returns health status in JSON format
- Always returns 200 OK
- Includes status ("healthy"), timestamp, and version ("1.0.0")

**Test requirements**:
- Verify response status code
- Verify JSON structure and field values
- Verify timestamp is current

#### GET /ca-cert
**Location**: `cmd/server/main.go:234-240`

**Functionality**:
- Returns CA certificate in PEM format
- Content-Type: application/x-pem-file
- Returns raw certificate bytes

**Test requirements**:
- Verify response status code
- Verify Content-Type header
- Verify PEM format validity
- Verify certificate can be parsed
- Verify certificate is a CA certificate

### Protected Endpoints

#### POST /v1/certificates
**Location**: `cmd/server/main.go:243-291`

**Functionality**:
- Requires OIDC authentication via Authorization header
- Accepts JSON with CSR field
- Validates CSR field is present and non-empty
- Retrieves OIDC claims from request context
- Issues certificate with 15-minute lifetime
- Embeds OIDC claims as X.509 extensions
- Returns certificate, CA cert, and expiration time

**Test requirements**:
- Success path: valid token + CSR → certificate
- Validation errors: missing/empty/invalid CSR
- Authentication errors: missing/invalid/expired tokens
- Server errors: signing failures
- Verify certificate properties (lifetime, claims, extensions)

### Middleware Components

#### loggingMiddleware
**Location**: `cmd/server/main.go:333-352`

**Functionality**:
- Logs all HTTP requests with structured fields
- Captures status code and response size
- Logs method, path, query, IP, latency, user-agent

**Test requirements**:
- Verify logging occurs for all requests
- Verify correct fields are logged
- Verify status and size are captured

#### recoveryMiddleware
**Location**: `cmd/server/main.go:361-372`

**Functionality**:
- Catches panics in handlers
- Logs panic with error details
- Returns 500 Internal Server Error
- Prevents server crash

**Test requirements**:
- Verify panic is caught
- Verify 500 response is returned
- Verify error is logged
- Verify subsequent requests still work

#### oidcValidator.Middleware
**Location**: `pkg/auth/oidc.go:280-314`

**Functionality**:
- Only applies to /v1/* paths (public paths bypass)
- Extracts Bearer token from Authorization header
- Validates token signature via OIDC provider
- Checks token against trust policies
- Stores validated claims in context
- Returns 401 for authentication failures

**Test requirements**:
- Verify public paths bypass authentication
- Verify /v1/* paths require token
- Verify Bearer token extraction
- Verify token validation
- Verify claims storage in context
- Verify error responses

---

## Dependencies Requiring Mocking

### 1. OIDC Provider

**Operations to mock**:
- OIDC discovery (`/.well-known/openid-configuration`)
- JWKS endpoint for public keys
- Token signature verification

**Mock strategy**:
```go
// Use httptest.Server to create fake OIDC provider
// Serve OIDC discovery document with test JWKS URL
// Serve JWKS with test public keys
// Generate signed JWTs using test private keys
```

**Libraries needed**:
- `gopkg.in/square/go-jose.v2` for JWT generation
- `net/http/httptest` for mock server

### 2. AWS KMS

**Operations to mock**:
- `GetPublicKey` - Returns ECC_NIST_P256 public key
- `Sign` - Signs digest with ECDSA SHA256

**Mock strategy**:
```go
// Use LocalSigner for most tests (already tested)
// Create KMS client interface for unit tests requiring mocks
// Integration tests can skip KMS or use LocalSigner
```

### 3. Certificate Authority

**Mock strategy**:
```go
// Use real CA implementation with LocalSigner
// LocalSigner is already tested and fast
// No need to mock CA operations
```

---

## Test Infrastructure

### Test Utilities Package Structure

```
internal/testutil/
├── oidc.go      - OIDC provider mocking and token generation
├── certs.go     - CSR generation and certificate verification
└── http.go      - HTTP request/response helpers
```

### OIDC Test Utilities (`internal/testutil/oidc.go`)

```go
package testutil

import (
    "crypto/rsa"
    "net/http/httptest"
    "gopkg.in/square/go-jose.v2"
    "gopkg.in/square/go-jose.v2/jwt"
)

// MockOIDCProvider creates a test OIDC provider with JWKS endpoint
type MockOIDCProvider struct {
    Server     *httptest.Server
    PrivateKey *rsa.PrivateKey
    Issuer     string
}

// NewMockOIDCProvider creates and starts a mock OIDC provider
func NewMockOIDCProvider() (*MockOIDCProvider, error)

// GenerateToken creates a signed JWT with custom claims
func (m *MockOIDCProvider) GenerateToken(claims map[string]interface{}) (string, error)

// Close shuts down the mock provider
func (m *MockOIDCProvider) Close()

// CreateTestClaims creates ValidatedClaims for testing
func CreateTestClaims() *auth.ValidatedClaims

// CreateGitHubClaims creates claims matching GitHub Actions format
func CreateGitHubClaims(repo, ref string) map[string]interface{}

// CreateBuildkiteClaims creates claims matching Buildkite format
func CreateBuildkiteClaims(org, pipeline string) map[string]interface{}
```

### Certificate Test Utilities (`internal/testutil/certs.go`)

```go
package testutil

import (
    "crypto/ecdsa"
    "crypto/x509"
)

// GenerateTestCSR creates a valid CSR for testing
func GenerateTestCSR() ([]byte, *ecdsa.PrivateKey, error)

// GenerateInvalidCSR creates a malformed CSR for error testing
func GenerateInvalidCSR() []byte

// ParseCertificateResponse parses the API certificate response
func ParseCertificateResponse(body []byte) (*x509.Certificate, error)

// VerifyCertificateChain verifies cert was signed by CA
func VerifyCertificateChain(cert, ca *x509.Certificate) error

// VerifyCertificateExtensions checks OIDC claims are embedded
func VerifyCertificateExtensions(cert *x509.Certificate, expectedClaims map[string]string) error

// VerifyCertificateExpiration checks cert has expected lifetime
func VerifyCertificateExpiration(cert *x509.Certificate, expectedDuration time.Duration) error
```

### HTTP Test Utilities (`internal/testutil/http.go`)

```go
package testutil

import (
    "io"
    "net/http"
    "net/http/httptest"
)

// MakeRequest creates and executes test HTTP request
func MakeRequest(handler http.Handler, method, path string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder

// ParseJSONResponse decodes JSON response into struct
func ParseJSONResponse(rec *httptest.ResponseRecorder, v interface{}) error

// CreateAuthHeader creates Bearer token Authorization header
func CreateAuthHeader(token string) map[string]string

// AssertJSONResponse checks status code and decodes JSON
func AssertJSONResponse(t *testing.T, rec *httptest.ResponseRecorder, expectedStatus int, v interface{})
```

---

## Detailed Test Scenarios

### GET /health Tests

**File**: `internal/server/handlers_test.go`

```go
package server

import (
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "testing"
    "time"

    "github.com/stretchr/testify/require"
)

func TestHandleHealth(t *testing.T) {
    tests := []struct {
        name           string
        expectedStatus int
    }{
        {
            name:           "returns 200 OK",
            expectedStatus: http.StatusOK,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            // Setup
            server := createTestServer(t)
            req := httptest.NewRequest("GET", "/health", nil)
            rec := httptest.NewRecorder()

            // Execute
            server.handleHealth(rec, req)

            // Verify
            require.Equal(t, tt.expectedStatus, rec.Code)

            var resp HealthResponse
            require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
            require.Equal(t, "healthy", resp.Status)
            require.Equal(t, "1.0.0", resp.Version)
            require.WithinDuration(t, time.Now(), resp.Time, 1*time.Second)
        })
    }
}
```

**Test cases**:
1. ✅ Returns 200 status code
2. ✅ Returns valid JSON response
3. ✅ Response contains "status", "time", "version" fields
4. ✅ Status is "healthy"
5. ✅ Time is recent (within 1 second)
6. ✅ Version is "1.0.0"

### GET /ca-cert Tests

**File**: `internal/server/handlers_test.go`

```go
package server

import (
    "crypto/x509"
    "encoding/pem"
    "net/http"
    "net/http/httptest"
    "testing"

    "github.com/stretchr/testify/require"
)

func TestHandleGetCACert(t *testing.T) {
    t.Run("returns CA certificate in PEM format", func(t *testing.T) {
        // Setup
        server := createTestServer(t)
        req := httptest.NewRequest("GET", "/ca-cert", nil)
        rec := httptest.NewRecorder()

        // Execute
        server.handleGetCACert(rec, req)

        // Verify
        require.Equal(t, http.StatusOK, rec.Code)
        require.Equal(t, "application/x-pem-file", rec.Header().Get("Content-Type"))

        // Parse PEM
        block, _ := pem.Decode(rec.Body.Bytes())
        require.NotNil(t, block, "response should be valid PEM")
        require.Equal(t, "CERTIFICATE", block.Type)

        // Parse certificate
        cert, err := x509.ParseCertificate(block.Bytes)
        require.NoError(t, err)
        require.True(t, cert.IsCA, "certificate should be a CA")
    })
}
```

**Test cases**:
1. ✅ Returns 200 status code
2. ✅ Content-Type is "application/x-pem-file"
3. ✅ Response is valid PEM format
4. ✅ Certificate can be parsed by x509.ParseCertificate
5. ✅ Certificate is a CA certificate (IsCA = true)

### POST /v1/certificates Tests

**File**: `internal/server/handlers_test.go`

#### Success Cases

```go
package server

import (
    "bytes"
    "encoding/json"
    "net/http/httptest"
    "testing"
    "time"

    "github.com/stretchr/testify/require"
    "github.com/wolfeidau/ci-oidc-ca/internal/testutil"
    "github.com/wolfeidau/ci-oidc-ca/pkg/auth"
)

func TestHandleIssueCertificate_Success(t *testing.T) {
    tests := []struct {
        name         string
        claims       *auth.ValidatedClaims
        csrGenerator func() []byte
        validate     func(*testing.T, *CertificateResponse, *x509.Certificate)
    }{
        {
            name:   "issues certificate with GitHub Actions claims",
            claims: testutil.CreateGitHubClaims("owner/repo", "refs/heads/main"),
            csrGenerator: func() []byte {
                csr, _, _ := testutil.GenerateTestCSR()
                return csr
            },
            validate: func(t *testing.T, resp *CertificateResponse, cert *x509.Certificate) {
                // Verify certificate properties
                require.NotEmpty(t, resp.Certificate)
                require.NotEmpty(t, resp.CACert)
                require.WithinDuration(t, time.Now().Add(15*time.Minute), resp.ExpiresAt, 1*time.Second)

                // Verify certificate extensions contain OIDC claims
                testutil.VerifyCertificateExtensions(t, cert, map[string]string{
                    "repository": "owner/repo",
                    "ref":        "refs/heads/main",
                })

                // Verify certificate lifetime
                require.WithinDuration(t, time.Now().Add(15*time.Minute), cert.NotAfter, 1*time.Second)

                // Verify key usage
                require.True(t, cert.KeyUsage&x509.KeyUsageDigitalSignature != 0)
                require.Contains(t, cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
            },
        },
        {
            name:   "includes repository owner in certificate subject",
            claims: testutil.CreateGitHubClaims("example-org/example-repo", "refs/heads/main"),
            validate: func(t *testing.T, resp *CertificateResponse, cert *x509.Certificate) {
                require.Contains(t, cert.Subject.Organization, "example-org")
            },
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            // Setup server with test CA and LocalSigner
            server := createTestServerWithAuth(t, tt.claims)

            // Create request with CSR
            reqBody := CertificateRequest{CSR: string(tt.csrGenerator())}
            body, _ := json.Marshal(reqBody)
            req := httptest.NewRequest("POST", "/v1/certificates", bytes.NewReader(body))
            rec := httptest.NewRecorder()

            // Execute
            server.handleIssueCertificate(rec, req)

            // Verify
            require.Equal(t, http.StatusOK, rec.Code)

            var resp CertificateResponse
            require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

            // Parse certificate
            cert := testutil.ParseCertificateResponse(resp.Certificate)

            // Run custom validations
            tt.validate(t, &resp, cert)
        })
    }
}
```

**Success test cases**:
1. ✅ Valid OIDC token + valid CSR returns 200
2. ✅ Response contains certificate, ca_cert, expires_at
3. ✅ Certificate is valid PEM format
4. ✅ Certificate is signed by CA
5. ✅ Certificate contains OIDC claims as extensions
6. ✅ Certificate subject is derived from OIDC claims
7. ✅ Certificate has 15-minute lifetime
8. ✅ Certificate includes repository owner in Organization
9. ✅ Certificate has correct key usage (DigitalSignature, KeyAgreement)
10. ✅ Certificate has ExtKeyUsageClientAuth

#### Validation Error Cases

```go
func TestHandleIssueCertificate_ValidationErrors(t *testing.T) {
    tests := []struct {
        name           string
        requestBody    interface{}
        expectedStatus int
        expectedError  string
    }{
        {
            name:           "missing CSR field returns 400",
            requestBody:    map[string]string{},
            expectedStatus: http.StatusBadRequest,
            expectedError:  "csr field is required",
        },
        {
            name:           "empty CSR field returns 400",
            requestBody:    CertificateRequest{CSR: ""},
            expectedStatus: http.StatusBadRequest,
            expectedError:  "csr field is required",
        },
        {
            name:           "invalid CSR PEM returns 400",
            requestBody:    CertificateRequest{CSR: "not-a-pem"},
            expectedStatus: http.StatusBadRequest,
        },
        {
            name:           "malformed JSON returns 400",
            requestBody:    "not-json",
            expectedStatus: http.StatusBadRequest,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            server := createTestServerWithAuth(t, testutil.CreateTestClaims())

            var body []byte
            if str, ok := tt.requestBody.(string); ok {
                body = []byte(str)
            } else {
                body, _ = json.Marshal(tt.requestBody)
            }

            req := httptest.NewRequest("POST", "/v1/certificates", bytes.NewReader(body))
            rec := httptest.NewRecorder()

            server.handleIssueCertificate(rec, req)

            require.Equal(t, tt.expectedStatus, rec.Code)
            if tt.expectedError != "" {
                var errResp map[string]string
                json.NewDecoder(rec.Body).Decode(&errResp)
                require.Contains(t, errResp["error"], tt.expectedError)
            }
        })
    }
}
```

**Validation error test cases**:
1. ❌ Missing CSR field returns 400
2. ❌ Empty CSR field returns 400
3. ❌ Invalid CSR PEM returns 400
4. ❌ CSR with invalid signature returns 400
5. ❌ Malformed JSON returns 400

#### Authentication Error Cases

```go
func TestHandleIssueCertificate_AuthenticationErrors(t *testing.T) {
    tests := []struct {
        name           string
        setupAuth      func(*http.Request, *MockOIDCProvider)
        expectedStatus int
    }{
        {
            name: "missing Authorization header returns 401",
            setupAuth: func(req *http.Request, provider *MockOIDCProvider) {
                // Don't set Authorization header
            },
            expectedStatus: http.StatusUnauthorized,
        },
        {
            name: "invalid Authorization header format returns 401",
            setupAuth: func(req *http.Request, provider *MockOIDCProvider) {
                req.Header.Set("Authorization", "InvalidFormat")
            },
            expectedStatus: http.StatusUnauthorized,
        },
        {
            name: "invalid token signature returns 401",
            setupAuth: func(req *http.Request, provider *MockOIDCProvider) {
                req.Header.Set("Authorization", "Bearer invalid.token.here")
            },
            expectedStatus: http.StatusUnauthorized,
        },
        {
            name: "expired token returns 401",
            setupAuth: func(req *http.Request, provider *MockOIDCProvider) {
                token, _ := provider.GenerateToken(map[string]interface{}{
                    "exp": time.Now().Add(-1 * time.Hour).Unix(),
                })
                req.Header.Set("Authorization", "Bearer "+token)
            },
            expectedStatus: http.StatusUnauthorized,
        },
        {
            name: "token not matching trust policy returns 401",
            setupAuth: func(req *http.Request, provider *MockOIDCProvider) {
                token, _ := provider.GenerateToken(map[string]interface{}{
                    "repository": "untrusted/repo",
                })
                req.Header.Set("Authorization", "Bearer "+token)
            },
            expectedStatus: http.StatusUnauthorized,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            // Setup with full middleware chain
            server, provider := createTestServerWithOIDC(t)
            defer provider.Close()

            csr, _, _ := testutil.GenerateTestCSR()
            reqBody := CertificateRequest{CSR: string(csr)}
            body, _ := json.Marshal(reqBody)

            req := httptest.NewRequest("POST", "/v1/certificates", bytes.NewReader(body))
            tt.setupAuth(req, provider)

            rec := httptest.NewRecorder()
            server.ServeHTTP(rec, req)

            require.Equal(t, tt.expectedStatus, rec.Code)
        })
    }
}
```

**Authentication error test cases**:
1. ❌ Missing Authorization header returns 401
2. ❌ Invalid Authorization header format returns 401
3. ❌ Invalid token signature returns 401
4. ❌ Expired token returns 401
5. ❌ Token from untrusted issuer returns 401
6. ❌ Token with wrong audience returns 401
7. ❌ Token not matching trust policy returns 401

### Middleware Tests

**File**: `internal/server/middleware_test.go`

```go
package server

import (
    "bytes"
    "io"
    "log/slog"
    "net/http"
    "net/http/httptest"
    "testing"

    "github.com/stretchr/testify/require"
)

func TestLoggingMiddleware(t *testing.T) {
    t.Run("logs request with correct fields", func(t *testing.T) {
        // Capture logs
        var logBuf bytes.Buffer
        logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

        // Create handler
        handler := loggingMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            w.WriteHeader(http.StatusOK)
            w.Write([]byte("test response"))
        }))

        // Make request
        req := httptest.NewRequest("GET", "/test?query=value", nil)
        req.Header.Set("User-Agent", "test-agent")
        rec := httptest.NewRecorder()
        handler.ServeHTTP(rec, req)

        // Verify log contains expected fields
        logOutput := logBuf.String()
        require.Contains(t, logOutput, "HTTP Request")
        require.Contains(t, logOutput, "status")
        require.Contains(t, logOutput, "method")
        require.Contains(t, logOutput, "path")
        require.Contains(t, logOutput, "query=value")
        require.Contains(t, logOutput, "test-agent")
        require.Contains(t, logOutput, "latency")
    })
}

func TestRecoveryMiddleware(t *testing.T) {
    t.Run("catches panic and returns 500", func(t *testing.T) {
        logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

        handler := recoveryMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            panic("test panic")
        }))

        req := httptest.NewRequest("GET", "/test", nil)
        rec := httptest.NewRecorder()

        // Should not panic
        require.NotPanics(t, func() {
            handler.ServeHTTP(rec, req)
        })

        // Should return 500
        require.Equal(t, http.StatusInternalServerError, rec.Code)
    })

    t.Run("continues serving subsequent requests", func(t *testing.T) {
        logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

        callCount := 0
        handler := recoveryMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            callCount++
            if callCount == 1 {
                panic("first request panics")
            }
            w.WriteHeader(http.StatusOK)
        }))

        // First request panics
        req1 := httptest.NewRequest("GET", "/test", nil)
        rec1 := httptest.NewRecorder()
        handler.ServeHTTP(rec1, req1)
        require.Equal(t, http.StatusInternalServerError, rec1.Code)

        // Second request succeeds
        req2 := httptest.NewRequest("GET", "/test", nil)
        rec2 := httptest.NewRecorder()
        handler.ServeHTTP(rec2, req2)
        require.Equal(t, http.StatusOK, rec2.Code)
    })
}
```

### OIDC Middleware Tests

**File**: `pkg/auth/middleware_test.go`

```go
func TestOIDCMiddleware(t *testing.T) {
    t.Run("allows public paths without authentication", func(t *testing.T) {
        provider := testutil.NewMockOIDCProvider(t)
        defer provider.Close()

        validator := createTestValidator(t, provider)

        publicPaths := []string{"/health", "/ca-cert", "/other"}
        for _, path := range publicPaths {
            t.Run(path, func(t *testing.T) {
                called := false
                handler := validator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                    called = true
                    w.WriteHeader(http.StatusOK)
                }))

                req := httptest.NewRequest("GET", path, nil)
                rec := httptest.NewRecorder()
                handler.ServeHTTP(rec, req)

                require.True(t, called, "handler should be called for public path")
                require.Equal(t, http.StatusOK, rec.Code)
            })
        }
    })

    t.Run("blocks /v1 paths without token", func(t *testing.T) {
        provider := testutil.NewMockOIDCProvider(t)
        defer provider.Close()

        validator := createTestValidator(t, provider)

        handler := validator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            t.Fatal("handler should not be called")
        }))

        req := httptest.NewRequest("POST", "/v1/certificates", nil)
        rec := httptest.NewRecorder()
        handler.ServeHTTP(rec, req)

        require.Equal(t, http.StatusUnauthorized, rec.Code)
    })

    t.Run("stores validated claims in context", func(t *testing.T) {
        provider := testutil.NewMockOIDCProvider(t)
        defer provider.Close()

        validator := createTestValidator(t, provider)
        token, _ := provider.GenerateToken(testutil.CreateGitHubClaims("owner/repo", "refs/heads/main"))

        var capturedClaims *auth.ValidatedClaims
        handler := validator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            claims, ok := auth.GetClaims(r.Context())
            require.True(t, ok, "claims should be in context")
            capturedClaims = claims
            w.WriteHeader(http.StatusOK)
        }))

        req := httptest.NewRequest("POST", "/v1/certificates", nil)
        req.Header.Set("Authorization", "Bearer "+token)
        rec := httptest.NewRecorder()
        handler.ServeHTTP(rec, req)

        require.Equal(t, http.StatusOK, rec.Code)
        require.NotNil(t, capturedClaims)
        require.Equal(t, "owner/repo", capturedClaims.Repository)
    })
}
```

### Integration Tests

**File**: `internal/server/integration_test.go`

```go
package server_test

import (
    "bytes"
    "context"
    "encoding/json"
    "net/http/httptest"
    "testing"
    "time"

    "github.com/stretchr/testify/require"
    "github.com/wolfeidau/ci-oidc-ca/internal/server"
    "github.com/wolfeidau/ci-oidc-ca/internal/testutil"
    "github.com/wolfeidau/ci-oidc-ca/pkg/auth"
)

func TestEndToEndCertificateIssuance(t *testing.T) {
    t.Run("GitHub Actions flow", func(t *testing.T) {
        // Setup mock OIDC provider
        oidcProvider := testutil.NewMockOIDCProvider(t)
        defer oidcProvider.Close()

        // Setup trust policies
        policies := []auth.TrustPolicy{
            {
                Name:     "GitHub Test",
                Issuer:   oidcProvider.Issuer,
                Audience: []string{"https://github.com/test-org"},
                RequiredClaims: map[string]any{
                    "repository": "test-org/test-repo",
                },
            },
        }

        // Create server with full setup
        server := createIntegrationServer(t, policies)

        // Generate OIDC token
        token, err := oidcProvider.GenerateToken(map[string]interface{}{
            "iss":              oidcProvider.Issuer,
            "aud":              "https://github.com/test-org",
            "sub":              "repo:test-org/test-repo:ref:refs/heads/main",
            "repository":       "test-org/test-repo",
            "repository_owner": "test-org",
            "ref":              "refs/heads/main",
            "exp":              time.Now().Add(1 * time.Hour).Unix(),
        })
        require.NoError(t, err)

        // Generate CSR
        csrPEM, privateKey, err := testutil.GenerateTestCSR()
        require.NoError(t, err)

        // Make certificate request
        reqBody := CertificateRequest{CSR: string(csrPEM)}
        body, _ := json.Marshal(reqBody)
        req := httptest.NewRequest("POST", "/v1/certificates", bytes.NewReader(body))
        req.Header.Set("Authorization", "Bearer "+token)
        req.Header.Set("Content-Type", "application/json")

        rec := httptest.NewRecorder()
        server.ServeHTTP(rec, req)

        // Verify response
        require.Equal(t, http.StatusOK, rec.Code)

        var resp CertificateResponse
        require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
        require.NotEmpty(t, resp.Certificate)
        require.NotEmpty(t, resp.CACert)

        // Parse and verify certificate
        cert := testutil.ParseCertificate(t, resp.Certificate)
        caCert := testutil.ParseCertificate(t, resp.CACert)

        // Verify certificate chain
        require.NoError(t, testutil.VerifyCertificateChain(cert, caCert))

        // Verify certificate contains OIDC claims
        testutil.VerifyCertificateExtensions(t, cert, map[string]string{
            "issuer":           oidcProvider.Issuer,
            "repository":       "test-org/test-repo",
            "repository_owner": "test-org",
        })

        // Verify certificate lifetime
        require.WithinDuration(t, time.Now().Add(15*time.Minute), cert.NotAfter, 1*time.Second)

        // Verify certificate subject
        require.Contains(t, cert.Subject.Organization, "test-org")

        // Verify public key matches CSR
        require.Equal(t, privateKey.Public(), cert.PublicKey)
    })
}
```

---

## Implementation Phases

### Phase 1: Test Infrastructure (Days 1-2)

**Objective**: Build foundation for all tests

**Tasks**:
1. Create `internal/testutil/` package structure
2. Implement mock OIDC provider with JWKS endpoint
3. Create JWT token generation helpers
4. Implement CSR generation utilities
5. Create certificate parsing/verification helpers
6. Build HTTP request/response test helpers

**Deliverables**:
- `internal/testutil/oidc.go` (complete)
- `internal/testutil/certs.go` (complete)
- `internal/testutil/http.go` (complete)

**Success criteria**:
- Mock OIDC provider can serve discovery and JWKS
- Can generate valid signed JWT tokens
- Can create test CSRs programmatically
- Helpers work in simple test cases

### Phase 2: Handler Unit Tests (Days 3-4)

**Objective**: Test individual handlers with mocked dependencies

**Tasks**:
1. Create `internal/server/handlers_test.go`
2. Implement `GET /health` tests (6 test cases)
3. Implement `GET /ca-cert` tests (5 test cases)
4. Implement `POST /v1/certificates` success tests (10 test cases)
5. Implement validation error tests (5 test cases)
6. Implement authentication error tests (7 test cases)

**Deliverables**:
- `internal/server/handlers_test.go` with 33+ test cases
- Test coverage for all three endpoints
- Both success and error paths covered

**Success criteria**:
- All handler tests pass
- Code coverage for handlers >80%
- Tests follow existing patterns from `local_test.go`

### Phase 3: Middleware Tests (Day 5)

**Objective**: Test middleware components independently

**Tasks**:
1. Create `internal/server/middleware_test.go`
2. Test logging middleware (3 test cases)
3. Test recovery middleware (2 test cases)
4. Create `pkg/auth/middleware_test.go`
5. Test OIDC middleware (5 test cases)

**Deliverables**:
- `internal/server/middleware_test.go` (complete)
- `pkg/auth/middleware_test.go` (complete)
- 10+ middleware test cases

**Success criteria**:
- All middleware behaviors verified
- Logging capture works correctly
- Panic recovery tested
- OIDC path filtering validated

### Phase 4: OIDC Validation Tests (Days 6-7)

**Objective**: Thoroughly test OIDC token validation and trust policies

**Tasks**:
1. Create `pkg/auth/oidc_test.go`
2. Test token validation with mock provider
3. Test trust policy matching
4. Test claim extraction for multiple providers
5. Test error handling for various failure modes

**Deliverables**:
- `pkg/auth/oidc_test.go` with comprehensive coverage
- Tests for GitHub, Buildkite, GitLab claim formats
- Trust policy validation tests

**Success criteria**:
- OIDC validation logic >80% covered
- All claim extraction paths tested
- Trust policy edge cases covered

### Phase 5: Integration Tests (Days 8-9)

**Objective**: Validate end-to-end flows

**Tasks**:
1. Create `internal/server/integration_test.go`
2. Implement end-to-end GitHub Actions flow
3. Implement Buildkite flow test
4. Implement GitLab flow test
5. Test concurrent requests
6. Test full middleware chain integration

**Deliverables**:
- `internal/server/integration_test.go` (complete)
- End-to-end tests for 3 CI providers
- Concurrent request handling test

**Success criteria**:
- Full certificate issuance flow works
- Multiple CI provider scenarios validated
- Integration tests catch real-world issues
- Overall code coverage >70%

---

## Test File Structure

```
ci-oidc-ca/
├── cmd/server/
│   └── main.go                 # Application entry point only
├── internal/
│   ├── server/                 # Business logic package
│   │   ├── server.go
│   │   ├── config.go
│   │   ├── handlers.go
│   │   ├── middleware.go
│   │   ├── signer.go
│   │   ├── types.go
│   │   ├── handlers_test.go    # NEW: Handler unit tests
│   │   ├── middleware_test.go  # NEW: Middleware tests
│   │   ├── integration_test.go # NEW: End-to-end tests
│   │   ├── config_test.go      # NEW: Config tests
│   │   └── server_test.go      # NEW: Server setup tests
│   └── testutil/               # Test utilities
│       ├── oidc.go             # NEW: OIDC test utilities
│       ├── certs.go            # NEW: Certificate test utilities
│       └── http.go             # NEW: HTTP test utilities
└── pkg/
    ├── auth/
    │   ├── oidc.go
    │   ├── oidc_test.go        # NEW: OIDC validator tests
    │   └── middleware_test.go  # NEW: OIDC middleware tests
    ├── ca/
    │   ├── ca.go
    │   └── ca_test.go          # NEW: CA operation tests
    └── signer/
        ├── local.go
        ├── local_test.go       # EXISTS
        ├── kms.go
        └── kms_test.go         # NEW: KMS signer tests (optional)
```

---

## Best Practices

### Follow Existing Patterns

From `pkg/signer/local_test.go`:
- Use `testify/require` for all assertions
- Use `t.TempDir()` for temporary file creation
- Use table-driven tests for multiple scenarios
- Test both success and error paths
- Use `slog` with error-level logging in tests

### Code Style Compliance

Per `CLAUDE.md`:
- Use `log/slog` for all logging operations
- Follow testify/require pattern (not assert)
- Run `make lint-fix` after writing tests
- Run `make test` to verify tests pass
- Ensure tests pass race detection (`-race` flag)

### Test Organization

- One test file per source file
- Group related tests with `t.Run()`
- Use descriptive test names following pattern: `TestFunctionName_Scenario`
- Document complex test scenarios with comments
- Keep test functions focused and readable

### Test Data Management

- Use table-driven tests for multiple scenarios
- Generate test data programmatically (don't check in large fixtures)
- Use constants for magic values
- Keep test data small and focused
- Use helper functions to reduce duplication

### Assertion Patterns

```go
// Prefer specific assertions
require.Equal(t, expected, actual)          // ✅ Good
require.True(t, actual == expected)         // ❌ Less clear

// Check errors appropriately
require.NoError(t, err)                     // ✅ Good
require.Nil(t, err)                         // ❌ Less specific

// Use appropriate time assertions
require.WithinDuration(t, expected, actual, delta)  // ✅ Good for timestamps
```

### HTTP Testing Patterns

```go
// Use httptest for handlers
rec := httptest.NewRecorder()
req := httptest.NewRequest("GET", "/path", nil)
handler.ServeHTTP(rec, req)

// Check response comprehensively
require.Equal(t, http.StatusOK, rec.Code)
require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

// Parse JSON responses
var resp ResponseType
require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
```

### Mock Server Patterns

```go
// Use httptest.Server for external dependencies
server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    // Mock response
}))
defer server.Close()

// Use server.URL in configuration
provider, _ := oidc.NewProvider(ctx, server.URL)
```

---

## Coverage Goals

### Target Coverage by Component

| Component | Current | Target | Priority |
|-----------|---------|--------|----------|
| cmd/server/main.go | 0% | N/A | Low (entry point only) |
| internal/server/*.go | 0% | 80% | High |
| pkg/auth/oidc.go | 0% | 85% | High |
| pkg/ca/ca.go | 0% | 80% | High |
| pkg/signer/local.go | 51% | 85% | Medium |
| pkg/signer/kms.go | 0% | 60% | Low |
| **Overall** | 14.3% | 70%+ | - |

### Critical Paths Requiring 100% Coverage

- OIDC token validation logic
- Trust policy enforcement
- Certificate claim embedding
- Authorization header parsing
- CSR validation
- Error handling for security-critical operations

---

## Priority Recommendations

### High Priority (MVP - Week 1)

Must-have for production confidence:

1. ✅ Test utilities for OIDC token generation
2. ✅ Test utilities for CSR generation
3. ✅ `GET /health` handler tests
4. ✅ `GET /ca-cert` handler tests
5. ✅ `POST /v1/certificates` happy path tests
6. ✅ OIDC middleware authentication tests
7. ✅ Trust policy validation tests
8. ✅ Certificate claim embedding tests

### Medium Priority (Complete Coverage - Week 2)

Important for robustness:

9. All validation error cases for `/v1/certificates`
10. All authentication error cases
11. Middleware unit tests (logging, recovery)
12. CA operation tests
13. Multiple CI provider integration tests
14. Certificate expiration validation tests

### Lower Priority (Advanced - Week 3+)

Nice-to-have for completeness:

15. KMS signer tests with mocks
16. Concurrent request handling tests
17. Performance benchmarks
18. Security-focused fuzzing tests
19. Load testing scenarios
20. Negative testing for edge cases

---

## Validation and Acceptance

### Definition of Done

A test suite is complete when:

- ✅ All handlers have >80% code coverage
- ✅ All middleware components are tested
- ✅ OIDC validation has comprehensive tests
- ✅ Both success and error paths are covered
- ✅ Integration tests verify end-to-end flows
- ✅ All tests pass with `make test`
- ✅ No linting errors with `make lint-fix`
- ✅ Tests pass with race detection enabled
- ✅ Coverage report shows >70% overall

### Acceptance Criteria

Before merging test suite:

1. Run `make test` - all tests pass
2. Run `make lint-fix` - no linting errors
3. Run `go test -race ./...` - no race conditions
4. Run `go tool cover -func=coverage.out` - verify coverage targets
5. Manual code review - tests are readable and maintainable
6. Documentation review - test scenarios are clear

---

## Next Steps

### Immediate Actions

1. Review this plan with team
2. Allocate 2 weeks for implementation
3. Set up test infrastructure first (Phase 1)
4. Implement tests incrementally (Phases 2-5)
5. Run continuous integration after each phase

### Long-term Improvements

- Add CI/CD pipeline with automated testing
- Set up coverage reporting in pull requests
- Add mutation testing for critical paths
- Implement chaos testing for resilience
- Create load testing suite for performance validation

---

## References

### Go Testing Documentation

- [Go Testing Package](https://pkg.go.dev/testing)
- [httptest Package](https://pkg.go.dev/net/http/httptest)
- [Testify Documentation](https://github.com/stretchr/testify)

### OIDC Testing

- [go-oidc Testing Strategies](https://github.com/coreos/go-oidc)
- [gopkg.in/square/go-jose.v2](https://pkg.go.dev/gopkg.in/square/go-jose.v2)
- [JWT Testing Best Practices](https://www.rfc-editor.org/rfc/rfc7519)

### Project-Specific

- See `pkg/signer/local_test.go` for existing test patterns
- See `CLAUDE.md` for code style requirements
- See `spec.md` for project architecture overview

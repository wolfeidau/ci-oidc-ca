//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// startTestServer starts a new instance of the CI OIDC CA server and returns its URL and a cleanup function
func startTestServer(t *testing.T, ctx context.Context, binaryPath string) (string, func()) {
	tmpDir := t.TempDir()
	port := findFreePort(t)

	// Get absolute path to trust policies file
	// The test runs from test/e2e, so go up two directories to reach project root
	trustPoliciesPath, err := filepath.Abs("../../.buildkite/ci-trust-policies.json")
	require.NoError(t, err, "failed to get absolute path to trust policies")

	cmd := exec.CommandContext(ctx, binaryPath,
		"--port", port,
		"--signer-type", "local",
		"--local-key-path", filepath.Join(tmpDir, "ca-key.pem"),
		"--local-cert-path", filepath.Join(tmpDir, "ca-cert.pem"),
		"--trust-policies-file", trustPoliciesPath,
		"--cert-lifetime", "15m",
	)

	// Capture output for debugging
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	require.NoError(t, cmd.Start(), "failed to start server")

	serverURL := fmt.Sprintf("http://localhost:%s", port)

	// Wait for server to be healthy
	healthy := waitForHealthy(t, serverURL, 10*time.Second)
	require.True(t, healthy, "server did not become healthy. stdout: %s, stderr: %s", stdout.String(), stderr.String())

	cleanup := func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		t.Logf("Server stdout: %s", stdout.String())
		t.Logf("Server stderr: %s", stderr.String())
	}

	return serverURL, cleanup
}

// findFreePort finds an available port on localhost
func findFreePort(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "failed to find free port")
	defer listener.Close()

	addr := listener.Addr().(*net.TCPAddr)
	return fmt.Sprintf("%d", addr.Port)
}

// waitForHealthy polls the health endpoint until it returns 200 or timeout occurs
func waitForHealthy(t *testing.T, serverURL string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	healthURL := serverURL + "/health"

	for time.Now().Before(deadline) {
		resp, err := http.Get(healthURL)
		if err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			return true
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}

	return false
}

// getOIDCToken retrieves an OIDC token from Buildkite or skips the test if not available
func getOIDCToken(t *testing.T) string {
	// Check if we're running in Buildkite
	if os.Getenv("BUILDKITE") != "true" {
		t.Skip("Not running in Buildkite, skipping OIDC test")
		return ""
	}

	// Request OIDC token from Buildkite agent
	cmd := exec.Command("buildkite-agent", "oidc", "request-token",
		"--audience", "https://ci-oidc-ca")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "failed to get OIDC token from buildkite-agent: %s", string(output))

	token := strings.TrimSpace(string(output))
	require.NotEmpty(t, token, "OIDC token is empty")

	return token
}

// generateTestCSR generates an ECDSA P-256 key pair and CSR for testing
func generateTestCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	// Generate ECDSA P-256 private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err, "failed to generate ECDSA key")

	// Create CSR template
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "ci-test-client",
			Organization: []string{"CI E2E Tests"},
		},
	}

	// Create CSR
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, privateKey)
	require.NoError(t, err, "failed to create CSR")

	// Encode to PEM
	csrPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})

	return privateKey, string(csrPEM)
}

// CertificateResponse represents the API response from /v1/certificates
type CertificateResponse struct {
	Certificate string `json:"certificate"`
	CACert      string `json:"ca_cert"`
	ExpiresAt   string `json:"expires_at"`
}

// ErrorResponse represents a structured error response from the API
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// issueCertificate calls the certificate issuance endpoint and returns the issued cert and CA cert
func issueCertificate(t *testing.T, serverURL, csrPEM, oidcToken string) ([]byte, []byte) {
	// Prepare request
	requestBody := map[string]string{
		"csr": csrPEM,
	}
	requestJSON, err := json.Marshal(requestBody)
	require.NoError(t, err, "failed to marshal request")

	// Make request
	req, err := http.NewRequest("POST", serverURL+"/v1/certificates", bytes.NewReader(requestJSON))
	require.NoError(t, err, "failed to create request")

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+oidcToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err, "failed to make request")
	defer resp.Body.Close()

	// Read response
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "failed to read response body")

	require.Equal(t, http.StatusOK, resp.StatusCode, "unexpected status code. body: %s", string(body))

	// Parse response
	var certResp CertificateResponse
	err = json.Unmarshal(body, &certResp)
	require.NoError(t, err, "failed to unmarshal response: %s", string(body))

	require.NotEmpty(t, certResp.Certificate, "certificate is empty")
	require.NotEmpty(t, certResp.CACert, "ca_cert is empty")
	require.NotEmpty(t, certResp.ExpiresAt, "expires_at is empty")

	return []byte(certResp.Certificate), []byte(certResp.CACert)
}

// validateCACertificate validates a CA certificate (self-signed, long-lived)
func validateCACertificate(t *testing.T, certPEM []byte) *x509.Certificate {
	// Parse certificate
	certBlock, _ := pem.Decode(certPEM)
	require.NotNil(t, certBlock, "failed to decode certificate PEM")
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err, "failed to parse certificate")

	// Verify it's a CA certificate
	require.True(t, cert.IsCA, "certificate should be a CA certificate")

	// Verify it's self-signed (issuer == subject)
	require.Equal(t, cert.Issuer.String(), cert.Subject.String(), "CA certificate should be self-signed")

	// Verify signature against itself
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool})
	require.NoError(t, err, "CA certificate signature verification failed")

	// Verify validity period
	now := time.Now()
	require.True(t, now.After(cert.NotBefore), "certificate not yet valid")
	require.True(t, now.Before(cert.NotAfter), "certificate expired")

	return cert
}

// validateCertificate validates the issued certificate against the CA certificate
func validateCertificate(t *testing.T, certPEM, caCertPEM []byte) *x509.Certificate {
	// Parse issued certificate
	certBlock, _ := pem.Decode(certPEM)
	require.NotNil(t, certBlock, "failed to decode certificate PEM")
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err, "failed to parse certificate")

	// Parse CA certificate
	caBlock, _ := pem.Decode(caCertPEM)
	require.NotNil(t, caBlock, "failed to decode CA certificate PEM")
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	require.NoError(t, err, "failed to parse CA certificate")

	// Verify signature chain
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	opts := x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	_, err = cert.Verify(opts)
	require.NoError(t, err, "certificate signature verification failed")

	// Verify validity period
	now := time.Now()
	require.True(t, now.After(cert.NotBefore), "certificate not yet valid")
	require.True(t, now.Before(cert.NotAfter), "certificate expired")

	// Verify certificate lifetime is reasonable (should be around 15 minutes)
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	require.Greater(t, lifetime, 10*time.Minute, "certificate lifetime too short")
	require.Less(t, lifetime, 20*time.Minute, "certificate lifetime too long")

	return cert
}

// OIDCExtensionOIDs defines the OIDs used for OIDC claim extensions
var OIDCExtensionOIDs = struct {
	Issuer     asn1.ObjectIdentifier
	Subject    asn1.ObjectIdentifier
	Repository asn1.ObjectIdentifier
	Ref        asn1.ObjectIdentifier
	Owner      asn1.ObjectIdentifier
}{
	Issuer:     asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 1},
	Subject:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 2},
	Repository: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 3},
	Ref:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 4},
	Owner:      asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 5},
}

// validateOIDCExtensions validates that OIDC claims are embedded in the certificate
func validateOIDCExtensions(t *testing.T, cert *x509.Certificate) map[string]string {
	claims := make(map[string]string)

	for _, ext := range cert.Extensions {
		oidStr := ext.Id.String()

		// Check if this is one of our OIDC extension OIDs
		var claimName string
		switch {
		case ext.Id.Equal(OIDCExtensionOIDs.Issuer):
			claimName = "issuer"
		case ext.Id.Equal(OIDCExtensionOIDs.Subject):
			claimName = "subject"
		case ext.Id.Equal(OIDCExtensionOIDs.Repository):
			claimName = "repository"
		case ext.Id.Equal(OIDCExtensionOIDs.Ref):
			claimName = "ref"
		case ext.Id.Equal(OIDCExtensionOIDs.Owner):
			claimName = "owner"
		default:
			continue // Not an OIDC extension
		}

		// Extension value is ASN.1 encoded, try to decode as UTF8String
		var value string
		_, err := asn1.Unmarshal(ext.Value, &value)
		if err != nil {
			// If unmarshal fails, try treating it as raw bytes
			value = string(ext.Value)
		}

		claims[claimName] = value
		t.Logf("Found OIDC extension: %s (OID: %s) = %s", claimName, oidStr, value)
	}

	// At minimum, we should have issuer and subject
	require.NotEmpty(t, claims["issuer"], "issuer claim not found in certificate extensions")
	require.NotEmpty(t, claims["subject"], "subject claim not found in certificate extensions")

	return claims
}

// getCACertificate fetches the CA certificate from the public endpoint
func getCACertificate(t *testing.T, serverURL string) []byte {
	resp, err := http.Get(serverURL + "/ca-cert")
	require.NoError(t, err, "failed to fetch CA certificate")
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode, "unexpected status code")

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "failed to read CA certificate")

	return body
}

// checkHealth checks the health endpoint and returns the response
func checkHealth(t *testing.T, serverURL string) map[string]interface{} {
	resp, err := http.Get(serverURL + "/health")
	require.NoError(t, err, "failed to check health")
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode, "health check failed")

	var health map[string]interface{}
	err = json.NewDecoder(resp.Body).Decode(&health)
	require.NoError(t, err, "failed to parse health response")

	return health
}

// parseErrorResponse parses and validates a structured error response
func parseErrorResponse(t *testing.T, resp *http.Response) ErrorResponse {
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "failed to read error response body")

	var errResp ErrorResponse
	err = json.Unmarshal(body, &errResp)
	require.NoError(t, err, "failed to unmarshal error response: %s", string(body))

	// Validate that both error and code are present
	require.NotEmpty(t, errResp.Error, "error message should not be empty")
	require.NotEmpty(t, errResp.Code, "error code should not be empty")

	t.Logf("Error response: code=%s, message=%s", errResp.Code, errResp.Error)

	return errResp
}

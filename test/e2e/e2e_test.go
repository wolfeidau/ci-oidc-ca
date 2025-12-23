//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var serverBinaryPath string

// TestMain builds the server binary once before running tests
func TestMain(m *testing.M) {
	// Create temp directory for build artifacts
	tmpDir := os.TempDir()
	binaryPath := filepath.Join(tmpDir, "ci-oidc-ca-test")

	// Build the server binary
	log.Printf("Building server binary at %s...", binaryPath)
	cmd := exec.Command("go", "build", "-o", binaryPath, "../../cmd/server")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatalf("Failed to build server: %v", err)
	}

	serverBinaryPath = binaryPath
	log.Printf("Server binary built successfully")

	// Run tests
	code := m.Run()

	// Cleanup
	os.Remove(binaryPath)
	os.Exit(code)
}

// TestE2E_HealthEndpoint tests the health check endpoint
func TestE2E_HealthEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Test health endpoint
	health := checkHealth(t, serverURL)

	// Validate health response
	require.Equal(t, "healthy", health["status"], "health status should be healthy")
	require.NotEmpty(t, health["time"], "health response should include time")
}

// TestE2E_CACertificateEndpoint tests the CA certificate endpoint
func TestE2E_CACertificateEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Fetch CA certificate
	caCertPEM := getCACertificate(t, serverURL)

	// Validate it's a valid CA certificate
	cert := validateCACertificate(t, caCertPEM)

	// Verify CA subject
	require.NotEmpty(t, cert.Subject.Organization, "CA should have organization set")
	require.Contains(t, cert.Subject.Organization[0], "Docker Builder CA", "CA subject should identify as Docker Builder CA")
}

// TestE2E_CertificateIssuance tests the full certificate issuance flow with OIDC
func TestE2E_CertificateIssuance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Generate CSR
	_, csrPEM := generateTestCSR(t)
	t.Logf("Generated test CSR")

	// Get OIDC token (will skip test if not running in Buildkite)
	oidcToken := getOIDCToken(t)
	t.Logf("Obtained OIDC token")

	// Issue certificate
	certPEM, caCertPEM := issueCertificate(t, serverURL, csrPEM, oidcToken)
	t.Logf("Issued certificate successfully")

	// Validate certificate signature and basic properties
	cert := validateCertificate(t, certPEM, caCertPEM)
	t.Logf("Certificate signature validated successfully")

	// Validate OIDC claims are embedded in extensions
	claims := validateOIDCExtensions(t, cert)
	t.Logf("Found %d OIDC claims in certificate extensions", len(claims))

	// Verify the issuer claim matches Buildkite
	require.Contains(t, claims["issuer"], "buildkite", "issuer claim should be Buildkite")

	// Log all claims for debugging
	for name, value := range claims {
		t.Logf("Claim %s = %s", name, value)
	}
}

// TestE2E_InvalidOIDCToken tests that invalid tokens are rejected
func TestE2E_InvalidOIDCToken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Generate CSR
	_, csrPEM := generateTestCSR(t)

	// Use an invalid token
	invalidToken := "invalid.jwt.token"

	// Prepare request
	requestBody := map[string]string{
		"csr": csrPEM,
	}
	requestJSON, err := json.Marshal(requestBody)
	require.NoError(t, err)

	// Make request
	req, err := http.NewRequest("POST", serverURL+"/v1/certificates", bytes.NewReader(requestJSON))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+invalidToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should get unauthorized
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "invalid token should result in 401")
}

// TestE2E_MissingAuthToken tests that requests without auth are rejected
func TestE2E_MissingAuthToken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Generate CSR
	_, csrPEM := generateTestCSR(t)

	// Prepare request without Authorization header
	requestBody := map[string]string{
		"csr": csrPEM,
	}
	requestJSON, err := json.Marshal(requestBody)
	require.NoError(t, err)

	// Make request
	req, err := http.NewRequest("POST", serverURL+"/v1/certificates", bytes.NewReader(requestJSON))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	// No Authorization header

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should get unauthorized
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "missing auth token should result in 401")
}

// TestE2E_MissingCSRField tests that requests without CSR field are rejected
func TestE2E_MissingCSRField(t *testing.T) {
	// Only run this test in Buildkite where we have OIDC tokens
	if os.Getenv("BUILDKITE") != "true" {
		t.Skip("Not running in Buildkite, skipping OIDC test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Get OIDC token
	oidcToken := getOIDCToken(t)

	// Prepare request without CSR field
	requestBody := map[string]string{}
	requestJSON, err := json.Marshal(requestBody)
	require.NoError(t, err)

	// Make request
	req, err := http.NewRequest("POST", serverURL+"/v1/certificates", bytes.NewReader(requestJSON))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+oidcToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should get bad request
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "missing CSR field should result in 400")

	// Validate error response structure and code
	errResp := parseErrorResponse(t, resp)
	require.Equal(t, "MISSING_FIELD", errResp.Code, "error code should be MISSING_FIELD")
	require.Contains(t, errResp.Error, "csr", "error message should mention CSR field")
}

// TestE2E_InvalidCSR tests that invalid CSRs are rejected
func TestE2E_InvalidCSR(t *testing.T) {
	// Only run this test in Buildkite where we have OIDC tokens
	if os.Getenv("BUILDKITE") != "true" {
		t.Skip("Not running in Buildkite, skipping OIDC test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Get OIDC token
	oidcToken := getOIDCToken(t)

	// Use an invalid CSR
	invalidCSR := "-----BEGIN CERTIFICATE REQUEST-----\nInvalidData\n-----END CERTIFICATE REQUEST-----"

	// Prepare request
	requestBody := map[string]string{
		"csr": invalidCSR,
	}
	requestJSON, err := json.Marshal(requestBody)
	require.NoError(t, err)

	// Make request
	req, err := http.NewRequest("POST", serverURL+"/v1/certificates", bytes.NewReader(requestJSON))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+oidcToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should get bad request
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "invalid CSR should result in 400")

	// Validate error response structure and code
	errResp := parseErrorResponse(t, resp)
	require.Contains(t, []string{"INVALID_CSR_PEM", "INVALID_CSR_FORMAT", "INVALID_CSR_SIGNATURE"},
		errResp.Code, "error code should be a CSR validation error")
}

// TestE2E_MultipleRequests tests that multiple certificate requests work
func TestE2E_MultipleRequests(t *testing.T) {
	// Only run this test in Buildkite where we have OIDC tokens
	if os.Getenv("BUILDKITE") != "true" {
		t.Skip("Not running in Buildkite, skipping OIDC test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	serverURL, cleanup := startTestServer(t, ctx, serverBinaryPath)
	defer cleanup()

	// Get OIDC token
	oidcToken := getOIDCToken(t)

	// Issue multiple certificates
	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprintf("Request_%d", i+1), func(t *testing.T) {
			// Generate unique CSR for each request
			_, csrPEM := generateTestCSR(t)

			// Issue certificate
			certPEM, caCertPEM := issueCertificate(t, serverURL, csrPEM, oidcToken)

			// Validate certificate
			cert := validateCertificate(t, certPEM, caCertPEM)

			// Validate OIDC extensions
			claims := validateOIDCExtensions(t, cert)
			require.NotEmpty(t, claims, "certificate should have OIDC claims")
		})
	}
}

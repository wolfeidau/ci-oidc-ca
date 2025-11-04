package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/gin-gonic/gin"
	"github.com/wolfeidau/ci-oidc-ca/pkg/auth"
	"github.com/wolfeidau/ci-oidc-ca/pkg/ca"
)

type Server struct {
	ca        *ca.CertificateAuthority
	validator *auth.OIDCValidator
	logger    *slog.Logger
}

// CertificateRequest represents a request for a new certificate
type CertificateRequest struct {
	CSR string `json:"csr" binding:"required"`
}

// CertificateResponse contains the issued certificate and CA cert
type CertificateResponse struct {
	Certificate string    `json:"certificate"`
	CACert      string    `json:"ca_cert"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// HealthResponse for health checks
type HealthResponse struct {
	Status  string    `json:"status"`
	Time    time.Time `json:"time"`
	Version string    `json:"version"`
}

func main() {
	// Initialize logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// Load configuration
	kmsKeyID := os.Getenv("KMS_KEY_ID")
	if kmsKeyID == "" {
		logger.Error("KMS_KEY_ID environment variable is required")
		os.Exit(1)
	}

	policiesFile := os.Getenv("TRUST_POLICIES_FILE")
	if policiesFile == "" {
		policiesFile = "/etc/builder-ca/policies.json"
	}

	// Initialize AWS KMS client
	ctx := context.Background()
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		logger.Error("Failed to load AWS config", "error", err)
		os.Exit(1)
	}
	kmsClient := kms.NewFromConfig(awsCfg)

	// Load or create CA certificate
	var caCertPEM []byte
	caCertFile := os.Getenv("CA_CERT_FILE")
	if caCertFile != "" {
		caCertPEM, err = os.ReadFile(caCertFile)
		if err != nil {
			logger.Warn("Failed to load CA certificate, will create self-signed", "error", err)
		}
	}

	// Initialize Certificate Authority
	certAuthority, err := ca.New(ctx, kmsClient, ca.Config{
		KMSKeyID:     kmsKeyID,
		CACertPEM:    caCertPEM,
		CAKeySpec:    types.KeySpecRsa2048, // You can make this configurable
		CertLifetime: 15 * time.Minute,
		Logger:       logger,
	})
	if err != nil {
		logger.Error("Failed to initialize CA", "error", err)
		os.Exit(1)
	}

	// Save CA certificate if newly created
	if caCertFile != "" && len(caCertPEM) == 0 {
		if err := os.WriteFile(caCertFile, certAuthority.GetCACertificate(), 0600); err != nil {
			logger.Error("Failed to save CA certificate", "error", err)
		}
	}

	// Load trust policies
	policies, err := auth.LoadPoliciesFromFile(policiesFile)
	if err != nil {
		// Use default policies if file doesn't exist
		logger.Warn("Failed to load policies file, using defaults", "error", err)
		policies = getDefaultPolicies()
	}

	// Initialize OIDC validator
	oidcValidator, err := auth.NewOIDCValidator(ctx, policies, logger)
	if err != nil {
		logger.Error("Failed to initialize OIDC validator", "error", err)
		os.Exit(1)
	}

	// Create server
	server := &Server{
		ca:        certAuthority,
		validator: oidcValidator,
		logger:    logger,
	}

	// Setup routes
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(ginLogger(logger))

	// Public endpoints
	r.GET("/health", server.handleHealth)
	r.GET("/ca-cert", server.handleGetCACert)

	// Protected endpoints
	protected := r.Group("/v1")
	protected.Use(oidcValidator.Middleware())
	{
		protected.POST("/certificates", server.handleIssueCertificate)
	}

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	logger.Info("Starting server", "port", port)
	if err := r.Run(":" + port); err != nil {
		logger.Error("Failed to start server", "error", err)
		os.Exit(1)
	}
}

// handleHealth handles health check requests
func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, HealthResponse{
		Status:  "healthy",
		Time:    time.Now(),
		Version: "1.0.0",
	})
}

// handleGetCACert returns the CA certificate
func (s *Server) handleGetCACert(c *gin.Context) {
	c.Data(http.StatusOK, "application/x-pem-file", s.ca.GetCACertificate())
}

// handleIssueCertificate issues a new client certificate
func (s *Server) handleIssueCertificate(c *gin.Context) {
	var req CertificateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get validated OIDC claims
	claims, ok := auth.GetClaims(c)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get OIDC claims"})
		return
	}

	// Convert claims to CA format
	caClaims := ca.OIDCClaims{
		Issuer:     claims.Issuer,
		Subject:    claims.Subject,
		Repository: claims.Repository,
		Pipeline:   claims.Pipeline,
	}

	// Issue certificate
	certPEM, err := s.ca.IssueClientCertificate(c.Request.Context(), []byte(req.CSR), caClaims)
	if err != nil {
		s.logger.Error("Failed to issue certificate", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue certificate"})
		return
	}

	// Calculate expiration time
	expiresAt := time.Now().Add(15 * time.Minute)

	c.JSON(http.StatusOK, CertificateResponse{
		Certificate: string(certPEM),
		CACert:      string(s.ca.GetCACertificate()),
		ExpiresAt:   expiresAt,
	})

	s.logger.Info("Certificate issued",
		"subject", claims.Subject,
		"repository", claims.Repository,
	)
}

// ginLogger creates a Gin logger middleware using slog
func ginLogger(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		query := c.Request.URL.RawQuery

		c.Next()

		latency := time.Since(start)

		logger.Info("HTTP Request",
			"status", c.Writer.Status(),
			"method", c.Request.Method,
			"path", path,
			"query", query,
			"ip", c.ClientIP(),
			"latency", latency,
			"user-agent", c.Request.UserAgent(),
			"body-size", c.Writer.Size(),
		)
	}
}

// getDefaultPolicies returns default trust policies for common CI/CD systems
func getDefaultPolicies() []auth.TrustPolicy {
	return []auth.TrustPolicy{
		{
			Name:     "GitHub Actions - Main Branch",
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: []string{"https://github.com/wolfeidau"},
			RequiredClaims: map[string]any{
				"ref": "refs/heads/main",
			},
			Permissions: []string{"build", "push"},
		},
		{
			Name:     "Buildkite Pipelines",
			Issuer:   "https://oidc.buildkite.com/example-org",
			Audience: []string{"https://buildkite.com/example-org"},
			RequiredClaims: map[string]any{
				"organization_slug": "example-org",
			},
			Permissions: []string{"build", "push"},
		},
		{
			Name:     "GitLab CI",
			Issuer:   "https://gitlab.com",
			Audience: []string{"https://gitlab.com"},
			RequiredClaims: map[string]any{
				"project_path": "example-group/*",
			},
			Permissions: []string{"build", "push"},
		},
	}
}

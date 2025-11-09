package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/gin-gonic/gin"
	"github.com/wolfeidau/ci-oidc-ca/pkg/auth"
	"github.com/wolfeidau/ci-oidc-ca/pkg/ca"
	"github.com/wolfeidau/ci-oidc-ca/pkg/signer"
)

var (
	certLifetime = 15 * time.Minute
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

	ctx := context.Background()

	// Initialize the signer based on environment configuration
	signerImpl, err := initializeSigner(ctx, logger)
	if err != nil {
		logger.Error("Failed to initialize signer", "error", err)
		os.Exit(1)
	}

	// Load trust policies
	policiesFile := os.Getenv("TRUST_POLICIES_FILE")
	if policiesFile == "" {
		policiesFile = "/etc/builder-ca/policies.json"
	}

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

	// Initialize Certificate Authority
	certAuthority, err := ca.New(ctx, ca.Config{
		Signer:       signerImpl,
		CertLifetime: certLifetime,
		Logger:       logger,
	})
	if err != nil {
		logger.Error("Failed to initialize CA", "error", err)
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

// initializeSigner creates the appropriate signer based on environment configuration
// It supports both KMS-based signing (production) and local file-based signing (development/testing)
func initializeSigner(ctx context.Context, logger *slog.Logger) (signer.Signer, error) {
	signerType := os.Getenv("SIGNER_TYPE")
	if signerType == "" {
		signerType = "kms" // Default to KMS for production use
	}

	logger.Info("Initializing signer", "type", signerType)

	switch signerType {
	case "local":
		// Local file-based signer for development and testing
		// Uses ECDSA P-256 to match production KMS configuration
		keyPath := os.Getenv("LOCAL_KEY_PATH")
		if keyPath == "" {
			keyPath = "./certs/ca-key.pem"
		}

		certPath := os.Getenv("LOCAL_CERT_PATH")
		if certPath == "" {
			certPath = "./certs/ca-cert.pem"
		}

		localSigner, err := signer.NewLocalSigner(ctx, signer.LocalSignerConfig{
			KeyPath:      keyPath,
			CACertPath:   certPath,
			GenerateKeys: true, // Automatically generate keys if they don't exist
			Logger:       logger,
		})
		if err != nil {
			return nil, err
		}

		return localSigner, nil

	case "kms":
		// KMS-based signer for production
		kmsKeyID := os.Getenv("KMS_KEY_ID")
		if kmsKeyID == "" {
			return nil, fmt.Errorf("KMS_KEY_ID environment variable is required when SIGNER_TYPE=kms")
		}

		// Initialize AWS KMS client
		awsCfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to load AWS config: %w", err)
		}
		kmsClient := kms.NewFromConfig(awsCfg)

		// Load existing CA certificate if provided
		var caCertPEM []byte
		caCertFile := os.Getenv("CA_CERT_FILE")
		if caCertFile != "" {
			caCertPEM, err = os.ReadFile(caCertFile)
			if err != nil {
				logger.Warn("Failed to load CA certificate, will create self-signed", "error", err)
			}
		}

		kmsSigner, err := signer.NewKMSSigner(ctx, kmsClient, signer.KMSSignerConfig{
			KeyID:     kmsKeyID,
			CACertPEM: caCertPEM,
			Logger:    logger,
		})
		if err != nil {
			return nil, err
		}

		// Save CA certificate if newly created and a path was specified
		if caCertFile != "" && len(caCertPEM) == 0 {
			caCert := kmsSigner.GetCACertificate()
			if err := os.WriteFile(caCertFile, pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: caCert.Raw,
			}), 0600); err != nil {
				logger.Error("Failed to save CA certificate", "error", err)
			}
		}

		return kmsSigner, nil

	default:
		return nil, fmt.Errorf("unsupported SIGNER_TYPE: %s (must be 'local' or 'kms')", signerType)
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
		Issuer:          claims.Issuer,
		Subject:         claims.Subject,
		Repository:      claims.Repository,
		RepositoryOwner: claims.RepositoryOwner,
		Pipeline:        claims.Pipeline,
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

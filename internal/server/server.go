package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfeidau/ci-oidc-ca/pkg/auth"
	"github.com/wolfeidau/ci-oidc-ca/pkg/ca"
)

// Server represents the HTTP server
type Server struct {
	ca         *ca.CertificateAuthority
	validator  *auth.OIDCValidator
	logger     *slog.Logger
	config     *Config
	httpServer *http.Server
}

// New creates a new Server instance
func New(ctx context.Context, cfg *Config, logger *slog.Logger) (*Server, error) {
	// Initialize signer
	signerImpl, err := initializeSigner(ctx, cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signer: %w", err)
	}

	// Initialize OIDC validator
	oidcValidator, err := auth.NewOIDCValidator(ctx, cfg.TrustPolicies, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize OIDC validator: %w", err)
	}

	// Initialize Certificate Authority
	certAuthority, err := ca.New(ctx, ca.Config{
		Signer:       signerImpl,
		CertLifetime: cfg.CertLifetime,
		Logger:       logger,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize CA: %w", err)
	}

	server := &Server{
		ca:        certAuthority,
		validator: oidcValidator,
		logger:    logger,
		config:    cfg,
	}

	// Setup HTTP server
	server.httpServer = server.setupHTTPServer()

	return server, nil
}

// setupHTTPServer configures routes and middleware
func (s *Server) setupHTTPServer() *http.Server {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /ca-cert", s.handleGetCACert)

	// Protected endpoints
	mux.HandleFunc("POST /v1/certificates", s.handleIssueCertificate)

	// Wrap handlers with middleware
	handler := recoveryMiddleware(s.logger)(
		loggingMiddleware(s.logger)(
			s.validator.Middleware(mux),
		),
	)

	return &http.Server{
		Addr:              ":" + s.config.Port,
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
	}
}

// Run starts the HTTP server
func (s *Server) Run() error {
	s.logger.Info("Starting server", "port", s.config.Port)
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Info("Shutting down server")
	return s.httpServer.Shutdown(ctx)
}

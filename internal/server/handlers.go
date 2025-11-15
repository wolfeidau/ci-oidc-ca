package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfeidau/ci-oidc-ca/pkg/auth"
	"github.com/wolfeidau/ci-oidc-ca/pkg/ca"
)

// handleHealth handles health check requests
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:  "healthy",
		Time:    time.Now(),
		Version: "1.0.0",
	})
}

// handleGetCACert returns the CA certificate
func (s *Server) handleGetCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(s.ca.GetCACertificate()); err != nil {
		s.logger.Error("Failed to write CA certificate", "error", err)
	}
}

// handleIssueCertificate issues a new client certificate
func (s *Server) handleIssueCertificate(w http.ResponseWriter, r *http.Request) {
	var req CertificateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorResponse(w, http.StatusBadRequest, ErrCodeBadRequest, "invalid request body: "+err.Error())
		return
	}

	// Validate required fields
	if req.CSR == "" {
		writeErrorResponse(w, http.StatusBadRequest, ErrCodeMissingField, "csr field is required")
		return
	}

	// Get validated OIDC claims
	claims, ok := auth.GetClaims(r.Context())
	if !ok {
		writeErrorResponse(w, http.StatusInternalServerError, ErrCodeMissingClaims, "failed to get OIDC claims")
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
	certPEM, err := s.ca.IssueClientCertificate(r.Context(), []byte(req.CSR), caClaims)
	if err != nil {
		// Check if this is a validation error (client's fault)
		if validationErr, ok := ca.GetValidationError(err); ok {
			writeErrorResponse(w, http.StatusBadRequest, validationErr.Code, validationErr.Message)
			return
		}
		// Otherwise it's a server error
		s.logger.Error("Failed to issue certificate", "error", err)
		writeErrorResponse(w, http.StatusInternalServerError, ErrCodeCertificateIssuance, "failed to issue certificate")
		return
	}

	// Calculate expiration time
	expiresAt := time.Now().Add(15 * time.Minute)

	writeJSON(w, http.StatusOK, CertificateResponse{
		Certificate: string(certPEM),
		CACert:      string(s.ca.GetCACertificate()),
		ExpiresAt:   expiresAt,
	})

	s.logger.Info("Certificate issued",
		"subject", claims.Subject,
		"repository", claims.Repository,
	)
}

// writeJSON writes a JSON response
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		// Log error but can't change response at this point
		slog.Error("Failed to encode JSON response", "error", err)
	}
}

// writeErrorResponse writes a structured error response with code and message
func writeErrorResponse(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, NewErrorResponse(code, message))
}

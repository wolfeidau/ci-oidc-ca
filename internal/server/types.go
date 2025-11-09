package server

import (
	"net/http"
	"time"
)

// CertificateRequest represents a request for a new certificate
type CertificateRequest struct {
	CSR string `json:"csr"`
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

// responseWriter wraps http.ResponseWriter to capture status code and size
type responseWriter struct {
	http.ResponseWriter
	status int
	size   int
}

func (w *responseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.size += n
	return n, err
}

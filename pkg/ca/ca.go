package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/wolfeidau/ci-oidc-ca/pkg/signer"
)

// Custom OIDs for OIDC claims in certificates
var (
	oidIssuer          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 1}
	oidSubject         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 2}
	oidRepository      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 3}
	oidPipeline        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 4}
	oidRepositoryOwner = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 5}
)

// CertificateAuthority manages certificate issuance using a pluggable signer
type CertificateAuthority struct {
	signer       signer.Signer
	logger       *slog.Logger
	certLifetime time.Duration
}

// Config for initializing the CA
type Config struct {
	Signer       signer.Signer
	CertLifetime time.Duration
	Logger       *slog.Logger
}

// OIDCClaims to embed in certificates
type OIDCClaims struct {
	Issuer          string
	Subject         string
	Repository      string
	RepositoryOwner string
	Pipeline        string
}

// New creates a new Certificate Authority instance
func New(ctx context.Context, config Config) (*CertificateAuthority, error) {
	if config.Signer == nil {
		return nil, fmt.Errorf("signer is required")
	}

	ca := &CertificateAuthority{
		signer:       config.Signer,
		logger:       config.Logger,
		certLifetime: config.CertLifetime,
	}

	if ca.certLifetime == 0 {
		ca.certLifetime = 15 * time.Minute // Default to 15 minutes
	}

	caCert := ca.signer.GetCACertificate()
	ca.logger.Info("Certificate Authority initialized",
		"subject", caCert.Subject.String(),
		"certLifetime", ca.certLifetime,
	)

	return ca, nil
}

// IssueClientCertificate issues a short-lived client certificate for mTLS
func (ca *CertificateAuthority) IssueClientCertificate(ctx context.Context, csr []byte, claims OIDCClaims) ([]byte, error) {
	// Parse the CSR
	block, _ := pem.Decode(csr)
	if block == nil {
		return nil, NewValidationError(ErrCodeInvalidCSRPEM, "failed to decode CSR PEM")
	}

	certReq, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, NewValidationError(ErrCodeInvalidCSRFormat, fmt.Sprintf("failed to parse CSR: %v", err))
	}

	// Verify CSR signature
	err = certReq.CheckSignature()
	if err != nil {
		return nil, NewValidationError(ErrCodeInvalidCSRSignature, fmt.Sprintf("invalid CSR signature: %v", err))
	}

	// Create certificate template
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	// Generate deterministic subject from OIDC claims
	// Note: CSR subject is intentionally ignored for security reasons
	// The subject is derived from verified OIDC claims only
	subject := generateSubjectFromClaims(claims)

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               subject,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(ca.certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Add OIDC claims as certificate extensions
	if err = ca.addOIDCExtensions(template, claims); err != nil {
		return nil, fmt.Errorf("failed to add OIDC extensions: %w", err)
	}

	// Get the CA certificate
	caCert := ca.signer.GetCACertificate()

	// Sign the certificate
	certDER, err := ca.signer.SignCertificate(ctx, template, caCert, certReq.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign certificate: %w", err)
	}

	// Create PEM encoded certificate
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	ca.logger.Info("Issued client certificate",
		"subject", template.Subject.String(),
		"serialNumber", template.SerialNumber.String(),
		"oidcIssuer", claims.Issuer,
		"oidcSubject", claims.Subject,
		"repositoryOwner", claims.RepositoryOwner,
		"repository", claims.Repository,
	)

	return certPEM, nil
}

// addOIDCExtensions adds OIDC claims as X.509 extensions
func (ca *CertificateAuthority) addOIDCExtensions(cert *x509.Certificate, claims OIDCClaims) error {
	extensions := []pkix.Extension{}

	if claims.Issuer != "" {
		ext, err := createExtension(oidIssuer, claims.Issuer)
		if err != nil {
			return err
		}
		extensions = append(extensions, ext)
	}

	if claims.Subject != "" {
		ext, err := createExtension(oidSubject, claims.Subject)
		if err != nil {
			return err
		}
		extensions = append(extensions, ext)
	}

	if claims.Repository != "" {
		ext, err := createExtension(oidRepository, claims.Repository)
		if err != nil {
			return err
		}
		extensions = append(extensions, ext)
	}

	if claims.Pipeline != "" {
		ext, err := createExtension(oidPipeline, claims.Pipeline)
		if err != nil {
			return err
		}
		extensions = append(extensions, ext)
	}

	if claims.RepositoryOwner != "" {
		ext, err := createExtension(oidRepositoryOwner, claims.RepositoryOwner)
		if err != nil {
			return err
		}
		extensions = append(extensions, ext)
	}

	cert.ExtraExtensions = extensions
	return nil
}

// GetCACertificate returns the CA certificate in PEM format
func (ca *CertificateAuthority) GetCACertificate() []byte {
	caCert := ca.signer.GetCACertificate()
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCert.Raw,
	})
}

// Helper functions

func generateSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, serialNumberLimit)
}

// generateSubjectFromClaims creates a deterministic subject DN from OIDC claims
func generateSubjectFromClaims(claims OIDCClaims) pkix.Name {
	// Generate a deterministic CN from the OIDC subject and issuer
	// Format: subject@issuer (e.g., "repo:owner/repo:ref:refs/heads/main@https://token.actions.githubusercontent.com")
	cn := fmt.Sprintf("%s@%s", claims.Subject, claims.Issuer)

	// Use repository owner as the organization for multi-tenant support
	org := []string{"CI/CD OIDC Certificate"}
	if claims.RepositoryOwner != "" {
		org = []string{claims.RepositoryOwner}
	}

	// Build organizational units from available claims
	var ou []string
	if claims.Repository != "" {
		ou = append(ou, fmt.Sprintf("Repository=%s", claims.Repository))
	}
	if claims.Pipeline != "" {
		ou = append(ou, fmt.Sprintf("Pipeline=%s", claims.Pipeline))
	}

	subject := pkix.Name{
		CommonName:         cn,
		Organization:       org,
		OrganizationalUnit: ou,
	}

	return subject
}

func createExtension(oid asn1.ObjectIdentifier, value string) (pkix.Extension, error) {
	extValue, err := asn1.Marshal(value)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:       oid,
		Critical: false,
		Value:    extValue,
	}, nil
}

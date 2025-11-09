package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"time"
)

// LocalSignerConfig contains configuration for the local file-based signer
// All keys are ECDSA P-256 for consistency with production KMS usage
type LocalSignerConfig struct {
	KeyPath      string // Path to private key file (PEM format)
	CACertPath   string // Path to CA certificate file (PEM format)
	GenerateKeys bool   // If true, generate new keys if they don't exist
	Logger       *slog.Logger
}

// LocalSigner implements the Signer interface using local ECDSA P-256 private keys
// This is intended for development and testing only
type LocalSigner struct {
	privateKey *ecdsa.PrivateKey
	publicKey  *ecdsa.PublicKey
	caCert     *x509.Certificate
	logger     *slog.Logger
	keyPath    string
	certPath   string
}

// NewLocalSigner creates a new local file-based signer using ECDSA P-256
func NewLocalSigner(ctx context.Context, config LocalSignerConfig) (*LocalSigner, error) {
	signer := &LocalSigner{
		logger:   config.Logger,
		keyPath:  config.KeyPath,
		certPath: config.CACertPath,
	}

	// Load or generate private key
	privateKey, err := signer.loadOrGeneratePrivateKey(config)
	if err != nil {
		return nil, fmt.Errorf("failed to load or generate private key: %w", err)
	}
	signer.privateKey = privateKey
	signer.publicKey = &privateKey.PublicKey

	// Load or generate CA certificate
	caCert, err := signer.loadOrGenerateCACert(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to load or generate CA certificate: %w", err)
	}
	signer.caCert = caCert

	signer.logger.Info("Local signer initialized",
		"keyPath", config.KeyPath,
		"certPath", config.CACertPath,
		"keyType", "ECDSA P-256",
		"subject", signer.caCert.Subject.String(),
	)

	return signer, nil
}

// Public returns the public key
func (s *LocalSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the digest using the local ECDSA private key
func (s *LocalSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signature, err := s.privateKey.Sign(rand, digest, opts)
	if err != nil {
		return nil, fmt.Errorf("local sign failed: %w", err)
	}
	return signature, nil
}

// SignCertificate signs a certificate using the local private key
func (s *LocalSigner) SignCertificate(ctx context.Context, template, parent *x509.Certificate, pubKey crypto.PublicKey) ([]byte, error) {
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, pubKey, s.privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}
	return certDER, nil
}

// GetCACertificate returns the CA certificate
func (s *LocalSigner) GetCACertificate() *x509.Certificate {
	return s.caCert
}

// loadOrGeneratePrivateKey loads an existing ECDSA P-256 private key or generates a new one
func (s *LocalSigner) loadOrGeneratePrivateKey(config LocalSignerConfig) (*ecdsa.PrivateKey, error) {
	// Try to load existing key
	if _, err := os.Stat(config.KeyPath); err == nil {
		keyPEM, err := os.ReadFile(config.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read private key file: %w", err)
		}

		privateKey, err := parseECDSAPrivateKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}

		s.logger.Info("Loaded existing ECDSA P-256 private key", "path", config.KeyPath)
		return privateKey, nil
	}

	// Generate new key if requested
	if !config.GenerateKeys {
		return nil, fmt.Errorf("private key not found at %s and GenerateKeys is false", config.KeyPath)
	}

	s.logger.Info("Generating new ECDSA P-256 private key")

	// Always use P-256 curve
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	// Marshal and save the key
	keyBytes, err := x509.MarshalECPrivateKey(ecdsaKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ECDSA key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	if err := os.WriteFile(config.KeyPath, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to write private key file: %w", err)
	}

	s.logger.Info("Generated and saved new ECDSA P-256 private key", "path", config.KeyPath)
	return ecdsaKey, nil
}

// loadOrGenerateCACert loads an existing CA certificate or generates a new self-signed one
func (s *LocalSigner) loadOrGenerateCACert(ctx context.Context, config LocalSignerConfig) (*x509.Certificate, error) {
	// Try to load existing certificate
	if _, err := os.Stat(config.CACertPath); err == nil {
		certPEM, err := os.ReadFile(config.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate file: %w", err)
		}

		block, _ := pem.Decode(certPEM)
		if block == nil {
			return nil, fmt.Errorf("failed to decode CA certificate PEM")
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
		}

		s.logger.Info("Loaded existing CA certificate", "path", config.CACertPath)
		return cert, nil
	}

	// Generate new self-signed CA certificate if requested
	if !config.GenerateKeys {
		return nil, fmt.Errorf("CA certificate not found at %s and GenerateKeys is false", config.CACertPath)
	}

	s.logger.Info("Generating new self-signed CA certificate")

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Docker Builder CA (Local Development)"},
			Country:      []string{"US"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0), // 10 years
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	// Create self-signed certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, s.publicKey, s.privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create self-signed certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signed certificate: %w", err)
	}

	// Save certificate
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	if err := os.WriteFile(config.CACertPath, certPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to write CA certificate file: %w", err)
	}

	s.logger.Info("Generated and saved new CA certificate", "path", config.CACertPath)
	return cert, nil
}

// parseECDSAPrivateKey parses a PEM-encoded ECDSA private key
// Supports both EC PRIVATE KEY and PKCS#8 formats
func parseECDSAPrivateKey(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)

	case "PRIVATE KEY":
		// PKCS#8 format
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKCS#8 private key: %w", err)
		}
		ecdsaKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key is not ECDSA (got %T)", key)
		}
		return ecdsaKey, nil

	default:
		return nil, fmt.Errorf("unsupported PEM type: %s (expected EC PRIVATE KEY or PRIVATE KEY)", block.Type)
	}
}

// Ensure LocalSigner implements both crypto.Signer and our Signer interface
var _ crypto.Signer = (*LocalSigner)(nil)
var _ Signer = (*LocalSigner)(nil)

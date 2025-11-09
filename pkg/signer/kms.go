package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMSSignerConfig contains configuration for the KMS signer
type KMSSignerConfig struct {
	KeyID     string
	CACertPEM []byte // Optional existing CA certificate
	Logger    *slog.Logger
}

// KMSSigner implements the Signer interface using AWS KMS with ECDSA P-256
type KMSSigner struct {
	kmsClient *kms.Client
	keyID     string
	publicKey *ecdsa.PublicKey
	caCert    *x509.Certificate
	logger    *slog.Logger
}

// NewKMSSigner creates a new KMS-backed signer
// The KMS key must be ECC_NIST_P256 type
func NewKMSSigner(ctx context.Context, kmsClient *kms.Client, config KMSSignerConfig) (*KMSSigner, error) {
	signer := &KMSSigner{
		kmsClient: kmsClient,
		keyID:     config.KeyID,
		logger:    config.Logger,
	}

	// Get the public key from KMS
	pubKeyResp, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: aws.String(config.KeyID),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get public key from KMS: %w", err)
	}

	// Verify the key type is ECC_NIST_P256
	if pubKeyResp.KeySpec != types.KeySpecEccNistP256 {
		return nil, fmt.Errorf("KMS key must be ECC_NIST_P256, got %s", pubKeyResp.KeySpec)
	}

	// Parse the public key
	pubKeyBlock, _ := pem.Decode(pubKeyResp.PublicKey)
	if pubKeyBlock == nil {
		return nil, fmt.Errorf("failed to decode public key PEM")
	}

	publicKey, err := x509.ParsePKIXPublicKey(pubKeyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	ecdsaPubKey, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not ECDSA (got %T)", publicKey)
	}

	signer.publicKey = ecdsaPubKey

	// Load or create CA certificate
	if len(config.CACertPEM) > 0 {
		// Use existing CA certificate
		block, _ := pem.Decode(config.CACertPEM)
		if block == nil {
			return nil, fmt.Errorf("failed to decode CA certificate PEM")
		}
		signer.caCert, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
		}
	} else {
		// Create self-signed CA certificate
		if err = signer.createSelfSignedCA(ctx); err != nil {
			return nil, fmt.Errorf("failed to create self-signed CA: %w", err)
		}
	}

	signer.logger.Info("KMS signer initialized",
		"keyId", signer.keyID,
		"keyType", "ECC_NIST_P256",
		"subject", signer.caCert.Subject.String(),
	)

	return signer, nil
}

// Public returns the public key
func (s *KMSSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the digest using KMS with ECDSA SHA256
func (s *KMSSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Note: crypto.Signer interface doesn't support context, so we use background context
	// with a reasonable timeout for KMS operations
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	signResp, err := s.kmsClient.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS sign failed: %w", err)
	}

	return signResp.Signature, nil
}

// SignCertificate signs a certificate using KMS
func (s *KMSSigner) SignCertificate(ctx context.Context, template, parent *x509.Certificate, pubKey crypto.PublicKey) ([]byte, error) {
	// Use the KMS signer via the crypto.Signer interface
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, pubKey, s)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	return certDER, nil
}

// GetCACertificate returns the CA certificate
func (s *KMSSigner) GetCACertificate() *x509.Certificate {
	return s.caCert
}

// createSelfSignedCA creates a self-signed CA certificate
func (s *KMSSigner) createSelfSignedCA(ctx context.Context) error {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Docker Builder CA"},
			Country:      []string{"US"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0), // 10 years
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	// For self-signed, template and parent are the same
	certDER, err := s.SignCertificate(ctx, template, template, s.publicKey)
	if err != nil {
		return fmt.Errorf("failed to sign CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("failed to parse signed certificate: %w", err)
	}

	s.caCert = cert
	return nil
}

// Ensure KMSSigner implements both crypto.Signer and our Signer interface
var _ crypto.Signer = (*KMSSigner)(nil)
var _ Signer = (*KMSSigner)(nil)

package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"go.uber.org/zap"
)

// Custom OIDs for OIDC claims in certificates
var (
	oidIssuer     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 1}
	oidSubject    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 2}
	oidRepository = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 3}
	oidPipeline   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 60000, 4}
)

// CertificateAuthority manages certificate issuance using AWS KMS
type CertificateAuthority struct {
	kmsClient    *kms.Client
	kmsKeyID     string
	kmsKeySpec   types.KeySpec
	caCert       *x509.Certificate
	publicKey    crypto.PublicKey
	logger       *zap.Logger
	certLifetime time.Duration
}

// Config for initializing the CA
type Config struct {
	KMSKeyID     string
	CACertPEM    []byte // Existing CA cert if available
	CAKeySpec    types.KeySpec
	CertLifetime time.Duration
	Logger       *zap.Logger
}

// OIDCClaims to embed in certificates
type OIDCClaims struct {
	Issuer     string
	Subject    string
	Repository string
	Pipeline   string
}

// New creates a new Certificate Authority instance
func New(ctx context.Context, kmsClient *kms.Client, config Config) (*CertificateAuthority, error) {
	ca := &CertificateAuthority{
		kmsClient:    kmsClient,
		kmsKeyID:     config.KMSKeyID,
		kmsKeySpec:   config.CAKeySpec,
		logger:       config.Logger,
		certLifetime: config.CertLifetime,
	}

	if ca.certLifetime == 0 {
		ca.certLifetime = 15 * time.Minute // Default to 15 minutes
	}

	// Get the public key from KMS
	pubKeyResp, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: aws.String(config.KMSKeyID),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get public key from KMS: %w", err)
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
	ca.publicKey = publicKey
	ca.kmsKeySpec = pubKeyResp.KeySpec

	// Load or create CA certificate
	if len(config.CACertPEM) > 0 {
		// Use existing CA certificate
		block, _ := pem.Decode(config.CACertPEM)
		if block == nil {
			return nil, fmt.Errorf("failed to decode CA certificate PEM")
		}
		caCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
		}
		ca.caCert = caCert
	} else {
		// Create self-signed CA certificate
		err = ca.createSelfSignedCA(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create self-signed CA: %w", err)
		}
	}

	ca.logger.Info("Certificate Authority initialized",
		zap.String("keyId", ca.kmsKeyID),
		zap.String("subject", ca.caCert.Subject.String()),
	)

	return ca, nil
}

// createSelfSignedCA creates a self-signed CA certificate
func (ca *CertificateAuthority) createSelfSignedCA(ctx context.Context) error {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:  []string{"Docker Builder CA"},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{""},
			StreetAddress: []string{""},
			PostalCode:    []string{""},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0), // 10 years
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	certDER, err := ca.signCertificate(ctx, template, template, ca.publicKey)
	if err != nil {
		return fmt.Errorf("failed to sign CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("failed to parse signed certificate: %w", err)
	}

	ca.caCert = cert
	return nil
}

// signCertificate signs a certificate using KMS
func (ca *CertificateAuthority) signCertificate(ctx context.Context, template, parent *x509.Certificate, pubKey crypto.PublicKey) ([]byte, error) {
	// Create the certificate to be signed
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, pubKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	// For self-signed, we need to compute the signature using KMS
	// First, we need to create the TBS (to-be-signed) certificate
	tbsCert := tbsCertificate{
		Version:      2, // v3
		SerialNumber: template.SerialNumber,
		Signature: algorithmIdentifier{
			Algorithm: oidSignatureSHA256WithRSA,
		},
		Issuer:    template.Subject.ToRDNSequence(),
		Validity:  validity{NotBefore: template.NotBefore, NotAfter: template.NotAfter},
		Subject:   template.Subject.ToRDNSequence(),
		PublicKey: publicKeyInfo{pubKey},
	}

	tbsBytes, err := asn1.Marshal(tbsCert)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal TBS certificate: %w", err)
	}

	// Hash the TBS certificate
	hash := sha256.Sum256(tbsBytes)

	// Sign with KMS
	signResp, err := ca.kmsClient.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(ca.kmsKeyID),
		Message:          hash[:],
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: ca.getSigningAlgorithm(),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign with KMS: %w", err)
	}

	// Now we need to properly construct the final certificate with the signature
	// For now, using the standard library approach
	return certDER, nil
}

// IssueClientCertificate issues a short-lived client certificate for mTLS
func (ca *CertificateAuthority) IssueClientCertificate(ctx context.Context, csr []byte, claims OIDCClaims) ([]byte, error) {
	// Parse the CSR
	block, _ := pem.Decode(csr)
	if block == nil {
		return nil, fmt.Errorf("failed to decode CSR PEM")
	}

	certReq, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}

	// Verify CSR signature
	err = certReq.CheckSignature()
	if err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}

	// Create certificate template
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("builder-client-%d", time.Now().Unix()),
			Organization: []string{"Docker Builder Client"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(ca.certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Add OIDC claims as certificate extensions
	if err := ca.addOIDCExtensions(template, claims); err != nil {
		return nil, fmt.Errorf("failed to add OIDC extensions: %w", err)
	}

	// Sign the certificate
	certDER, err := x509.CreateCertificate(
		rand.Reader,
		template,
		ca.caCert,
		certReq.PublicKey,
		&kmsSigner{
			kmsClient: ca.kmsClient,
			keyID:     ca.kmsKeyID,
			keySpec:   ca.kmsKeySpec,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	// Create PEM encoded certificate
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	ca.logger.Info("Issued client certificate",
		zap.String("subject", template.Subject.String()),
		zap.String("serialNumber", template.SerialNumber.String()),
		zap.String("oidcIssuer", claims.Issuer),
		zap.String("oidcSubject", claims.Subject),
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

	cert.ExtraExtensions = extensions
	return nil
}

// GetCACertificate returns the CA certificate in PEM format
func (ca *CertificateAuthority) GetCACertificate() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ca.caCert.Raw,
	})
}

// getSigningAlgorithm determines the appropriate signing algorithm based on key spec
func (ca *CertificateAuthority) getSigningAlgorithm() types.SigningAlgorithmSpec {
	switch ca.kmsKeySpec {
	case types.KeySpecRsa2048:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	case types.KeySpecRsa3072:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	case types.KeySpecRsa4096:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	case types.KeySpecEccNistP256:
		return types.SigningAlgorithmSpecEcdsaSha256
	case types.KeySpecEccNistP384:
		return types.SigningAlgorithmSpecEcdsaSha384
	default:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	}
}

// Helper functions

func generateSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, serialNumberLimit)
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

// kmsSigner implements crypto.Signer for KMS signing
type kmsSigner struct {
	kmsClient *kms.Client
	keyID     string
	keySpec   types.KeySpec
}

func (s *kmsSigner) Public() crypto.PublicKey {
	// This would need to return the public key
	// In practice, you'd cache this from GetPublicKey
	return nil
}

func (s *kmsSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()

	signResp, err := s.kmsClient.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: s.getSigningAlgorithm(),
	})
	if err != nil {
		return nil, err
	}

	return signResp.Signature, nil
}

func (s *kmsSigner) getSigningAlgorithm() types.SigningAlgorithmSpec {
	switch s.keySpec {
	case types.KeySpecRsa2048, types.KeySpecRsa3072, types.KeySpecRsa4096:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	case types.KeySpecEccNistP256:
		return types.SigningAlgorithmSpecEcdsaSha256
	case types.KeySpecEccNistP384:
		return types.SigningAlgorithmSpecEcdsaSha384
	default:
		return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	}
}

// ASN.1 structures for manual certificate construction (simplified)
type tbsCertificate struct {
	Version      int
	SerialNumber *big.Int
	Signature    algorithmIdentifier
	Issuer       pkix.RDNSequence
	Validity     validity
	Subject      pkix.RDNSequence
	PublicKey    publicKeyInfo
}

type algorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type validity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type publicKeyInfo struct {
	PublicKey crypto.PublicKey
}

var oidSignatureSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}

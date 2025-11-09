package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewLocalSigner_GenerateKeys(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError, // Reduce noise in tests
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "ca-key.pem"),
		CACertPath:   filepath.Join(tempDir, "ca-cert.pem"),
		GenerateKeys: true,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)
	require.NotNil(t, signer)

	// Verify the key type is ECDSA P-256
	pubKey, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok, "Public key should be ECDSA")
	require.Equal(t, elliptic.P256(), pubKey.Curve, "Curve should be P-256")

	// Verify CA certificate
	caCert := signer.GetCACertificate()
	require.NotNil(t, caCert)
	require.True(t, caCert.IsCA)
	require.Equal(t, "Docker Builder CA (Local Development)", caCert.Subject.Organization[0])

	// Verify files were created
	require.FileExists(t, config.KeyPath)
	require.FileExists(t, config.CACertPath)
}

func TestNewLocalSigner_LoadExistingKeys(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	keyPath := filepath.Join(tempDir, "ca-key.pem")
	certPath := filepath.Join(tempDir, "ca-cert.pem")

	// First, generate keys
	config := LocalSignerConfig{
		KeyPath:      keyPath,
		CACertPath:   certPath,
		GenerateKeys: true,
		Logger:       logger,
	}

	signer1, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	originalCert := signer1.GetCACertificate()

	// Now load the same keys
	signer2, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	loadedCert := signer2.GetCACertificate()

	// Verify the certificates match
	require.Equal(t, originalCert.SerialNumber, loadedCert.SerialNumber)
	require.Equal(t, originalCert.Subject.String(), loadedCert.Subject.String())
	require.Equal(t, originalCert.Raw, loadedCert.Raw)
}

func TestNewLocalSigner_NoGenerateKeys_Fails(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "nonexistent-key.pem"),
		CACertPath:   filepath.Join(tempDir, "nonexistent-cert.pem"),
		GenerateKeys: false,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.Error(t, err)
	require.Nil(t, signer)
	require.Contains(t, err.Error(), "private key not found")
}

func TestLocalSigner_Sign(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "ca-key.pem"),
		CACertPath:   filepath.Join(tempDir, "ca-cert.pem"),
		GenerateKeys: true,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	// Create a digest to sign
	data := []byte("test data to sign")
	hash := sha256.Sum256(data)

	// Sign the digest
	signature, err := signer.Sign(rand.Reader, hash[:], crypto.SHA256)
	require.NoError(t, err)
	require.NotEmpty(t, signature)

	// Verify the signature
	pubKey := signer.Public().(*ecdsa.PublicKey)
	valid := ecdsa.VerifyASN1(pubKey, hash[:], signature)
	require.True(t, valid, "Signature should be valid")
}

func TestLocalSigner_SignCertificate(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "ca-key.pem"),
		CACertPath:   filepath.Join(tempDir, "ca-cert.pem"),
		GenerateKeys: true,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	// Generate a client key pair
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Create a certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "test-client",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Sign the certificate
	caCert := signer.GetCACertificate()
	certDER, err := signer.SignCertificate(ctx, template, caCert, &clientKey.PublicKey)
	require.NoError(t, err)
	require.NotEmpty(t, certDER)

	// Parse and verify the signed certificate
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	require.Equal(t, "test-client", cert.Subject.CommonName)
	require.Equal(t, caCert.Subject.String(), cert.Issuer.String())

	// Verify the certificate chain
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	opts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	chains, err := cert.Verify(opts)
	require.NoError(t, err)
	require.NotEmpty(t, chains)
}

func TestLocalSigner_ImplementsInterfaces(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "ca-key.pem"),
		CACertPath:   filepath.Join(tempDir, "ca-cert.pem"),
		GenerateKeys: true,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	// Verify it implements crypto.Signer
	var _ crypto.Signer = signer
	require.NotNil(t, signer.Public())

	// Verify it implements our Signer interface
	var _ Signer = signer
	require.NotNil(t, signer.GetCACertificate())
}

func TestParseECDSAPrivateKey_ECFormat(t *testing.T) {
	// Generate an ECDSA key
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Encode to PEM (EC PRIVATE KEY format)
	keyBytes, err := x509.MarshalECPrivateKey(ecdsaKey)
	require.NoError(t, err)

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	// Parse it
	parsedKey, err := parseECDSAPrivateKey(keyPEM)
	require.NoError(t, err)
	require.Equal(t, ecdsaKey.D, parsedKey.D)
	require.Equal(t, ecdsaKey.Curve, parsedKey.Curve)
}

func TestParseECDSAPrivateKey_PKCS8Format(t *testing.T) {
	// Generate an ECDSA key
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Encode to PKCS#8 PEM
	keyBytes, err := x509.MarshalPKCS8PrivateKey(ecdsaKey)
	require.NoError(t, err)

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	})

	// Parse it
	parsedKey, err := parseECDSAPrivateKey(keyPEM)
	require.NoError(t, err)
	require.Equal(t, ecdsaKey.D, parsedKey.D)
	require.Equal(t, ecdsaKey.Curve, parsedKey.Curve)
}

func TestParseECDSAPrivateKey_InvalidPEM(t *testing.T) {
	// Test with invalid PEM
	invalidPEM := []byte("not a valid PEM")
	_, err := parseECDSAPrivateKey(invalidPEM)
	require.Error(t, err)
	require.Contains(t, err.Error(), "failed to decode PEM block")
}

func TestParseECDSAPrivateKey_UnsupportedType(t *testing.T) {
	// Test with unsupported PEM type
	unsupportedPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: []byte("data"),
	})
	_, err := parseECDSAPrivateKey(unsupportedPEM)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported PEM type")
}

func TestLocalSigner_KeyCurve(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	config := LocalSignerConfig{
		KeyPath:      filepath.Join(tempDir, "ca-key.pem"),
		CACertPath:   filepath.Join(tempDir, "ca-cert.pem"),
		GenerateKeys: true,
		Logger:       logger,
	}

	signer, err := NewLocalSigner(ctx, config)
	require.NoError(t, err)

	// Verify the key is specifically P-256
	pubKey := signer.Public().(*ecdsa.PublicKey)
	require.Equal(t, elliptic.P256(), pubKey.Curve)
	require.Equal(t, 256, pubKey.Curve.Params().BitSize)
}

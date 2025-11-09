package signer

import (
	"context"
	"crypto"
	"crypto/x509"
)

// Signer defines the interface for signing certificates
// This embeds crypto.Signer for compatibility with x509.CreateCertificate
type Signer interface {
	crypto.Signer

	// SignCertificate signs a certificate and returns the DER-encoded certificate
	SignCertificate(ctx context.Context, template, parent *x509.Certificate, pubKey crypto.PublicKey) ([]byte, error)

	// GetCACertificate returns the CA certificate (for signers that manage their own CA)
	GetCACertificate() *x509.Certificate
}

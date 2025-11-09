package server

import (
	"context"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/wolfeidau/ci-oidc-ca/pkg/signer"
)

// initializeSigner creates the appropriate signer based on environment configuration
// It supports both KMS-based signing (production) and local file-based signing (development/testing)
func initializeSigner(ctx context.Context, cfg *Config, logger *slog.Logger) (signer.Signer, error) {
	logger.Info("Initializing signer", "type", cfg.SignerType)

	switch cfg.SignerType {
	case "local":
		// Local file-based signer for development and testing
		// Uses ECDSA P-256 to match production KMS configuration
		localSigner, err := signer.NewLocalSigner(ctx, signer.LocalSignerConfig{
			KeyPath:      cfg.LocalKeyPath,
			CACertPath:   cfg.LocalCertPath,
			GenerateKeys: true, // Automatically generate keys if they don't exist
			Logger:       logger,
		})
		if err != nil {
			return nil, err
		}

		return localSigner, nil

	case "kms":
		// KMS-based signer for production
		if cfg.KMSKeyID == "" {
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
		if cfg.CACertFile != "" {
			caCertPEM, err = os.ReadFile(cfg.CACertFile)
			if err != nil {
				logger.Warn("Failed to load CA certificate, will create self-signed", "error", err)
			}
		}

		kmsSigner, err := signer.NewKMSSigner(ctx, kmsClient, signer.KMSSignerConfig{
			KeyID:     cfg.KMSKeyID,
			CACertPEM: caCertPEM,
			Logger:    logger,
		})
		if err != nil {
			return nil, err
		}

		// Save CA certificate if newly created and a path was specified
		if cfg.CACertFile != "" && len(caCertPEM) == 0 {
			caCert := kmsSigner.GetCACertificate()
			if err := os.WriteFile(cfg.CACertFile, pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: caCert.Raw,
			}), 0600); err != nil {
				logger.Error("Failed to save CA certificate", "error", err)
			}
		}

		return kmsSigner, nil

	default:
		return nil, fmt.Errorf("unsupported SIGNER_TYPE: %s (must be 'local' or 'kms')", cfg.SignerType)
	}
}

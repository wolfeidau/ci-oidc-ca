package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/alecthomas/kong"
	"github.com/wolfeidau/ci-oidc-ca/internal/server"
)

var (
	version = "dev"

	cli struct {
		Version           kong.VersionFlag
		Port              string `help:"Port to listen on" default:"8080" env:"PORT"`
		CertLifetime      string `help:"Certificate lifetime" default:"15m" env:"CERT_LIFETIME"`
		TrustPoliciesFile string `help:"Path to trust policies file" default:"./trust-policies.yaml" env:"TRUST_POLICIES_FILE"`
		SignerType        string `help:"Signer type" default:"kms" env:"SIGNER_TYPE"`
		KMSKeyID          string `help:"KMS key ID" default:"" env:"KMS_KEY_ID"`
		CACertFile        string `help:"CA cert file" default:"./certs/ca-cert.pem" env:"CA_CERT_FILE"`
		LocalKeyPath      string `help:"Local key path" default:"./certs/ca-key.pem" env:"LOCAL_KEY_PATH"`
		LocalCertPath     string `help:"Local cert path" default:"./certs/ca-cert.pem" env:"LOCAL_CERT_PATH"`
	}
)

func main() {
	kong.Parse(&cli,
		kong.Vars{
			"version": version,
		},
		kong.Description("CI OIDC CA Server"),
		kong.UsageOnError(),
	)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	ctx := context.Background()

	// Create configuration from CLI parameters
	cfg, err := server.NewConfig(server.ConfigParams{
		Port:              cli.Port,
		CertLifetime:      cli.CertLifetime,
		TrustPoliciesFile: cli.TrustPoliciesFile,
		SignerType:        cli.SignerType,
		KMSKeyID:          cli.KMSKeyID,
		CACertFile:        cli.CACertFile,
		LocalKeyPath:      cli.LocalKeyPath,
		LocalCertPath:     cli.LocalCertPath,
	})
	if err != nil {
		logger.Error("Failed to create configuration", "error", err)
		os.Exit(1)
	}

	logger.Info("Configuration loaded", "port", cfg.Port, "signer_type", cfg.SignerType, "policies_file", cfg.TrustPoliciesFile)

	// Create and run server
	srv, err := server.New(ctx, cfg, logger)
	if err != nil {
		logger.Error("Failed to create server", "error", err)
		os.Exit(1)
	}

	if err := srv.Run(); err != nil {
		logger.Error("Server failed", "error", err)
		os.Exit(1)
	}
}

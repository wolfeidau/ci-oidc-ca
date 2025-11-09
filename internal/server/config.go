package server

import (
	"fmt"
	"time"

	"github.com/wolfeidau/ci-oidc-ca/pkg/auth"
)

// Config holds all server configuration
type Config struct {
	Port              string
	CertLifetime      time.Duration
	TrustPoliciesFile string
	TrustPolicies     []auth.TrustPolicy

	// Signer configuration
	SignerType    string
	KMSKeyID      string
	CACertFile    string
	LocalKeyPath  string
	LocalCertPath string
}

// ConfigParams holds the parameters needed to create a Config
type ConfigParams struct {
	Port              string
	CertLifetime      string
	TrustPoliciesFile string
	SignerType        string
	KMSKeyID          string
	CACertFile        string
	LocalKeyPath      string
	LocalCertPath     string
}

// NewConfig creates a new Config from the provided parameters
func NewConfig(params ConfigParams) (*Config, error) {
	// Parse certificate lifetime duration
	certLifetime, err := time.ParseDuration(params.CertLifetime)
	if err != nil {
		return nil, fmt.Errorf("invalid certificate lifetime: %w", err)
	}

	cfg := &Config{
		Port:          params.Port,
		CertLifetime:  certLifetime,
		SignerType:    params.SignerType,
		KMSKeyID:      params.KMSKeyID,
		CACertFile:    params.CACertFile,
		LocalKeyPath:  params.LocalKeyPath,
		LocalCertPath: params.LocalCertPath,
	}

	// Load trust policies
	cfg.TrustPoliciesFile = params.TrustPoliciesFile

	policies, err := auth.LoadPoliciesFromFile(params.TrustPoliciesFile)
	if err != nil {
		// Use default policies if file doesn't exist
		policies = getDefaultPolicies()
	}
	cfg.TrustPolicies = policies

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return cfg, nil
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if c.SignerType == "kms" && c.KMSKeyID == "" {
		return fmt.Errorf("KMS_KEY_ID is required when SIGNER_TYPE=kms")
	}
	if len(c.TrustPolicies) == 0 {
		return fmt.Errorf("at least one trust policy must be configured")
	}
	return nil
}

// getDefaultPolicies returns default trust policies for common CI/CD systems
func getDefaultPolicies() []auth.TrustPolicy {
	return []auth.TrustPolicy{
		{
			Name:     "GitHub Actions - Main Branch",
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: []string{"https://github.com/wolfeidau"},
			RequiredClaims: map[string]any{
				"ref": "refs/heads/main",
			},
			Permissions: []string{"build", "push"},
		},
		{
			Name:     "Buildkite Pipelines",
			Issuer:   "https://oidc.buildkite.com/example-org",
			Audience: []string{"https://buildkite.com/example-org"},
			RequiredClaims: map[string]any{
				"organization_slug": "example-org",
			},
			Permissions: []string{"build", "push"},
		},
		{
			Name:     "GitLab CI",
			Issuer:   "https://gitlab.com",
			Audience: []string{"https://gitlab.com"},
			RequiredClaims: map[string]any{
				"project_path": "example-group/*",
			},
			Permissions: []string{"build", "push"},
		},
	}
}

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
)

// OIDCValidator handles OIDC token validation
type OIDCValidator struct {
	providers map[string]*oidc.Provider // issuer URL -> provider
	policies  []TrustPolicy
	logger    *slog.Logger
}

// TrustPolicy defines which OIDC tokens to trust based on claims
type TrustPolicy struct {
	Name           string         `json:"name"`
	Issuer         string         `json:"issuer"`
	Audience       []string       `json:"audience,omitempty"`
	RequiredClaims map[string]any `json:"required_claims"`
	Permissions    []string       `json:"permissions"`
}

// ValidatedClaims contains the validated OIDC claims
type ValidatedClaims struct {
	Issuer          string         `json:"iss"`
	Subject         string         `json:"sub"`
	Audience        []string       `json:"aud"`
	Repository      string         `json:"repository,omitempty"`
	RepositoryOwner string         `json:"repository_owner,omitempty"`
	Pipeline        string         `json:"pipeline_slug,omitempty"`
	Ref             string         `json:"ref,omitempty"`
	JobID           string         `json:"job_workflow_ref,omitempty"`
	Raw             map[string]any `json:"-"`
}

// NewOIDCValidator creates a new OIDC validator
func NewOIDCValidator(ctx context.Context, policies []TrustPolicy, logger *slog.Logger) (*OIDCValidator, error) {
	validator := &OIDCValidator{
		providers: make(map[string]*oidc.Provider),
		policies:  policies,
		logger:    logger,
	}

	// Initialize OIDC providers for each unique issuer
	for _, policy := range policies {
		if _, exists := validator.providers[policy.Issuer]; !exists {
			provider, err := oidc.NewProvider(ctx, policy.Issuer)
			if err != nil {
				return nil, fmt.Errorf("failed to create OIDC provider for %s: %w", policy.Issuer, err)
			}
			validator.providers[policy.Issuer] = provider
			logger.Info("OIDC provider initialized", "issuer", policy.Issuer)
		}
	}

	return validator, nil
}

// ValidateToken validates an OIDC token against configured policies
func (v *OIDCValidator) ValidateToken(ctx context.Context, token string) (*ValidatedClaims, error) {
	// Parse token without verification first to get issuer
	unverifiedToken, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	claims, ok := unverifiedToken.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid token claims")
	}

	issuer, ok := claims["iss"].(string)
	if !ok {
		return nil, fmt.Errorf("missing issuer claim")
	}

	// Get the provider for this issuer
	provider, exists := v.providers[issuer]
	if !exists {
		return nil, fmt.Errorf("untrusted issuer: %s", issuer)
	}

	// Find matching policies for this issuer to get allowed audiences
	var allowedAudiences []string
	for _, policy := range v.policies {
		if policy.Issuer == issuer {
			allowedAudiences = append(allowedAudiences, policy.Audience...)
		}
	}

	// Verify the token with audience validation
	// We'll try each allowed audience until one works
	var idToken *oidc.IDToken
	var lastErr error

	if len(allowedAudiences) == 0 {
		// If no audiences specified in policies, we must skip the check
		// but this should be documented as a security risk
		verifier := provider.Verifier(&oidc.Config{
			SkipClientIDCheck: true,
		})
		idToken, lastErr = verifier.Verify(ctx, token)
	} else {
		// Try each allowed audience
		for _, aud := range allowedAudiences {
			verifier := provider.Verifier(&oidc.Config{
				ClientID: aud,
			})
			idToken, lastErr = verifier.Verify(ctx, token)
			if lastErr == nil {
				break
			}
		}
	}

	if lastErr != nil {
		return nil, fmt.Errorf("failed to verify token: %w", lastErr)
	}

	// Extract claims
	var rawClaims map[string]any
	if err := idToken.Claims(&rawClaims); err != nil {
		return nil, fmt.Errorf("failed to extract claims: %w", err)
	}

	// Build validated claims
	validatedClaims := &ValidatedClaims{
		Issuer:  issuer,
		Subject: idToken.Subject,
		Raw:     rawClaims,
	}

	// Extract audience
	if aud, ok := rawClaims["aud"].([]any); ok {
		for _, a := range aud {
			if audStr, ok := a.(string); ok {
				validatedClaims.Audience = append(validatedClaims.Audience, audStr)
			}
		}
	} else if aud, ok := rawClaims["aud"].(string); ok {
		validatedClaims.Audience = []string{aud}
	}

	// Extract common CI/CD claims
	if repo, ok := rawClaims["repository"].(string); ok {
		validatedClaims.Repository = repo
	}

	// Extract repository owner from provider-specific claims
	// GitHub Actions: repository_owner
	// Buildkite: organization_slug
	// GitLab: namespace_path
	// Fallback: parse from repository field (owner/repo)
	if owner, ok := rawClaims["repository_owner"].(string); ok {
		validatedClaims.RepositoryOwner = owner
	} else if orgSlug, ok := rawClaims["organization_slug"].(string); ok {
		validatedClaims.RepositoryOwner = orgSlug
	} else if namespace, ok := rawClaims["namespace_path"].(string); ok {
		validatedClaims.RepositoryOwner = namespace
	} else if validatedClaims.Repository != "" {
		// Parse owner from repository field (e.g., "owner/repo" -> "owner")
		if parts := strings.Split(validatedClaims.Repository, "/"); len(parts) >= 1 {
			validatedClaims.RepositoryOwner = parts[0]
		}
	}

	if pipeline, ok := rawClaims["pipeline_slug"].(string); ok {
		validatedClaims.Pipeline = pipeline
	}
	if ref, ok := rawClaims["ref"].(string); ok {
		validatedClaims.Ref = ref
	}
	if jobID, ok := rawClaims["job_workflow_ref"].(string); ok {
		validatedClaims.JobID = jobID
	}

	// Check against trust policies
	if err := v.checkTrustPolicies(validatedClaims); err != nil {
		return nil, fmt.Errorf("token does not match any trust policy: %w", err)
	}

	v.logger.Info("Token validated successfully",
		"issuer", validatedClaims.Issuer,
		"subject", validatedClaims.Subject,
		"repositoryOwner", validatedClaims.RepositoryOwner,
		"repository", validatedClaims.Repository,
	)

	return validatedClaims, nil
}

// checkTrustPolicies verifies if the claims match any trust policy
func (v *OIDCValidator) checkTrustPolicies(claims *ValidatedClaims) error {
	for _, policy := range v.policies {
		if policy.Issuer != claims.Issuer {
			continue
		}

		// Check audience if specified
		if len(policy.Audience) > 0 {
			audMatch := false
			for _, policyAud := range policy.Audience {
				if slices.Contains(claims.Audience, policyAud) {
					audMatch = true
				}
			}
			if !audMatch {
				continue
			}
		}

		// Check required claims
		allMatch := true
		for key, expectedValue := range policy.RequiredClaims {
			actualValue, exists := claims.Raw[key]
			if !exists {
				allMatch = false
				break
			}

			// Handle different types of matching
			if !v.claimMatches(actualValue, expectedValue) {
				allMatch = false
				break
			}
		}

		if allMatch {
			v.logger.Debug("Token matched trust policy", "policy", policy.Name)
			return nil
		}
	}

	return fmt.Errorf("no matching trust policy found")
}

// claimMatches checks if a claim value matches the expected value
func (v *OIDCValidator) claimMatches(actual, expected any) bool {
	// Convert both to strings for comparison
	actualStr := fmt.Sprintf("%v", actual)

	switch exp := expected.(type) {
	case string:
		// Exact match or prefix match (e.g., "refs/heads/*")
		if strings.HasSuffix(exp, "*") {
			prefix := strings.TrimSuffix(exp, "*")
			return strings.HasPrefix(actualStr, prefix)
		}
		return actualStr == exp
	case []any:
		// Match any value in the list
		for _, e := range exp {
			if v.claimMatches(actual, e) {
				return true
			}
		}
		return false
	default:
		expectedStr := fmt.Sprintf("%v", expected)
		return actualStr == expectedStr
	}
}

type contextKey string

const claimsContextKey contextKey = "oidc_claims"

// Middleware creates an http.Handler middleware for OIDC validation
// It only validates requests to paths starting with /v1
func (v *OIDCValidator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only apply OIDC validation to protected paths (/v1/*)
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}

		// Extract token from Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeJSONError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}

		// Remove "Bearer " prefix
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if token == authHeader {
			writeJSONError(w, http.StatusUnauthorized, "invalid authorization header format")
			return
		}

		// Validate token
		claims, err := v.ValidateToken(r.Context(), token)
		if err != nil {
			v.logger.Error("Token validation failed", "error", err)
			writeJSONError(w, http.StatusUnauthorized, "invalid token")
			return
		}

		// Store claims in context for later use
		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GetClaims retrieves validated OIDC claims from context
func GetClaims(ctx context.Context) (*ValidatedClaims, bool) {
	claims, ok := ctx.Value(claimsContextKey).(*ValidatedClaims)
	return claims, ok
}

// writeJSONError writes a JSON error response
func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// LoadPoliciesFromFile loads trust policies from a JSON file
func LoadPoliciesFromFile(filename string) ([]TrustPolicy, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read policies file: %w", err)
	}

	var config struct {
		TrustPolicies []TrustPolicy `json:"trust_policies"`
	}

	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse policies file: %w", err)
	}

	return config.TrustPolicies, nil
}

# Docker Builder CA Service - Project Overview

## Project Goal
Build a Docker builder service that developers can connect to using OIDC from CI running on Kubernetes, with research on how remote Docker builders work and how to provide secure access over the internet.

## Architecture Decisions

### Core Components
1. **Remote Docker Builder**: Using BuildKit's client-server architecture with `buildkitd` daemon
2. **Authentication**: OIDC tokens from CI/CD systems (GitHub Actions, Buildkite, GitLab, etc.)
3. **Authorization**: mTLS certificates for builder access
4. **Certificate Authority**: AWS KMS-backed CA for signing short-lived certificates

### Security Flow
```
CI System → OIDC Token → API Gateway 
    ↓
Control Plane API
    ├── Validates OIDC token against trust policies
    ├── Issues short-lived client cert (15 min)
    └── Signs using AWS KMS
    ↓
CI System → mTLS Certificate → BuildKit Daemon
```

## Implementation Details

### Technology Stack
- **Language**: Go
- **CA Backend**: AWS KMS (hardware security, FIPS 140-2 Level 3)
- **Web Framework**: Gin
- **OIDC Validation**: coreos/go-oidc
- **Logging**: Uber Zap
- **Container**: Docker with BuildKit

### Key Design Choices

1. **AWS KMS for CA**:
   - Private key never leaves HSM
   - Cost-effective (~$1/month + $0.03 per 10k operations)
   - Alternative to AWS Private CA ($400/month)

2. **Short-lived Certificates**:
   - 15-minute lifetime
   - No revocation needed
   - Embedded OIDC claims for audit

3. **Trust Policies**:
   - JSON-based configuration
   - Support for multiple CI/CD providers
   - Claim-based authorization with wildcards

## Project Structure Created

```
docker-builder-ca/
├── cmd/server/main.go          # Main API server
├── pkg/
│   ├── ca/ca.go                # KMS-based Certificate Authority
│   └── auth/oidc.go            # OIDC token validation  
├── configs/policies.json        # Trust policies configuration
├── scripts/setup.sh            # AWS KMS setup automation
├── docker-compose.yml          # Local development environment
├── Dockerfile                  # Container image
├── go.mod & go.sum            # Go dependencies
└── README.md                   # Complete documentation
```

## Features Implemented

### Certificate Authority (`pkg/ca/ca.go`)
- KMS key management and signing
- Self-signed or intermediate CA support
- X.509 certificate generation with custom extensions
- OIDC claims embedded as certificate extensions (OIDs 1.3.6.1.4.1.60000.1-4)

### OIDC Validator (`pkg/auth/oidc.go`)
- Multi-provider support (GitHub, Buildkite, GitLab, CircleCI)
- Dynamic OIDC discovery
- Flexible claim matching with wildcards
- Trust policy engine

### API Server (`cmd/server/main.go`)
- RESTful endpoints for certificate issuance
- Health checks and monitoring
- Structured JSON logging
- Middleware for OIDC authentication

## Trust Policy Example
```json
{
  "name": "GitHub Actions - Main Branch",
  "issuer": "https://token.actions.githubusercontent.com",
  "required_claims": {
    "repository": "your-org/your-repo",
    "ref": "refs/heads/main"
  },
  "permissions": ["build", "push"]
}
```

## Deployment Considerations

### AWS Requirements
- KMS key with Sign/GetPublicKey permissions
- IAM role/credentials for KMS access
- Estimated costs: ~$1/month + minimal per-operation fees

### For Production
1. Deploy CA service to Kubernetes with appropriate IAM roles
2. Configure BuildKit daemons with mTLS enabled
3. Set up trust policies for your CI/CD systems
4. Update CI pipelines to request certificates
5. Monitor certificate issuance via structured logs

## Next Steps to Continue

1. **Testing**: Run `./scripts/setup.sh` to create KMS key and test locally
2. **Trust Policies**: Customize `configs/policies.json` for your CI/CD providers
3. **BuildKit Setup**: Configure BuildKit daemons for mTLS with issued certificates
4. **CI Integration**: Add OIDC token retrieval to your pipelines
5. **Production**: Deploy to Kubernetes with proper networking and monitoring

## Key Insights from Research

- **BuildKit** is the optimal choice for remote Docker building with native mTLS support
- **OIDC tokens** from CI providers contain rich claims for authorization decisions  
- **AWS KMS** provides cost-effective HSM-backed signing vs AWS Private CA
- **Short-lived certificates** eliminate complex revocation requirements
- **SPIFFE/SPIRE** patterns informed the identity and certificate design

This implementation provides a production-ready foundation for secure, auditable remote Docker builds with strong identity verification through OIDC and hardware-backed certificate signing.
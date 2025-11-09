# Docker Builder CA Service

A Go-based Certificate Authority service that issues short-lived mTLS certificates for Docker builders based on OIDC token validation. Uses AWS KMS for secure key management.

## Architecture Overview

```
CI System (GitHub/Buildkite/GitLab)
    ↓ [OIDC Token]
CA Service API
    ├── Validates OIDC token against trust policies
    ├── Issues short-lived certificate (15 min)
    └── Signs with AWS KMS
    ↓ [mTLS Certificate]
BuildKit Daemon (mTLS authenticated)
```

## Features

- **OIDC Authentication**: Validates tokens from GitHub Actions, Buildkite, GitLab CI, etc.
- **AWS KMS Integration**: CA private key never leaves KMS, all signing done in HSM
- **Short-lived Certificates**: 15-minute certificates eliminate need for revocation
- **Trust Policies**: Flexible JSON-based policies to control which OIDC tokens are trusted
- **OIDC Claims in Certificates**: Embeds claims as X.509 extensions for audit trail
- **Zero Trust**: Every build gets unique certificate based on verified identity

## Quick Start

### Prerequisites

- Go 1.21+
- AWS Account with KMS access
- Docker & Docker Compose
- AWS CLI configured

### Setup

1. Clone the repository and run setup:
```bash
cd docker-builder-ca
./scripts/setup.sh
```

This will:
- Create a KMS key for CA signing
- Build and start the service
- Generate a CA certificate
- Set up environment variables

2. Configure trust policies in `configs/policies.json`:
```json
{
  "trust_policies": [
    {
      "name": "GitHub Actions - Main Branch",
      "issuer": "https://token.actions.githubusercontent.com",
      "required_claims": {
        "repository": "your-org/your-repo",
        "ref": "refs/heads/main"
      },
      "permissions": ["build", "push"]
    }
  ]
}
```

3. Start the service:
```bash
docker-compose up -d
```

## Usage

### From GitHub Actions

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      id-token: write  # Required for OIDC
    steps:
      - name: Get OIDC Token
        uses: actions/github-script@v6
        with:
          script: |
            const token = await core.getIDToken('https://your-ca-service.com')
            core.setSecret(token)
            core.exportVariable('OIDC_TOKEN', token)
      
      - name: Get mTLS Certificate
        run: |
          # Generate CSR
          openssl req -new -newkey rsa:2048 -nodes \
            -keyout client.key -out client.csr \
            -subj "/CN=github-builder/O=CI"
          
          # Request certificate
          curl -X POST https://your-ca-service.com/v1/certificates \
            -H "Authorization: Bearer $OIDC_TOKEN" \
            -H "Content-Type: application/json" \
            -d "{\"csr\": \"$(cat client.csr | base64 -w0)\"}" \
            -o response.json
          
          # Extract certificate
          jq -r '.certificate' response.json > client.crt
          jq -r '.ca_cert' response.json > ca.crt
      
      - name: Build with BuildKit
        run: |
          buildctl \
            --addr tcp://buildkit.example.com:8443 \
            --tlscert client.crt \
            --tlskey client.key \
            --tlscacert ca.crt \
            build \
            --frontend dockerfile.v0 \
            --local context=. \
            --local dockerfile=.
```

### From Buildkite

```yaml
steps:
  - label: ":docker: Build with mTLS"
    plugins:
      - oidc-checkout#v1:
          audience: https://your-ca-service.com
    commands:
      - |
        # BUILDKITE_OIDC_TOKEN is set by the plugin
        CSR=$(openssl req -new -newkey rsa:2048 -nodes -keyout client.key -subj "/CN=buildkite-builder/O=CI" 2>/dev/null)
        
        RESPONSE=$(curl -X POST https://your-ca-service.com/v1/certificates \
          -H "Authorization: Bearer $BUILDKITE_OIDC_TOKEN" \
          -H "Content-Type: application/json" \
          -d "{\"csr\": \"$CSR\"}")
        
        echo "$RESPONSE" | jq -r '.certificate' > client.crt
        echo "$RESPONSE" | jq -r '.ca_cert' > ca.crt
        
        # Use with buildctl
        buildctl --addr tcp://buildkit:8443 \
          --tlscert client.crt --tlskey client.key --tlscacert ca.crt \
          build --frontend dockerfile.v0 --local context=. --local dockerfile=.
```

## API Endpoints

### Public Endpoints

- `GET /health` - Health check
- `GET /ca-cert` - Download CA certificate

### Protected Endpoints (require OIDC token)

- `POST /v1/certificates` - Issue a new certificate
  ```json
  {
    "csr": "-----BEGIN CERTIFICATE REQUEST-----..."
  }
  ```
  
  Response:
  ```json
  {
    "certificate": "-----BEGIN CERTIFICATE-----...",
    "ca_cert": "-----BEGIN CERTIFICATE-----...",
    "expires_at": "2024-01-01T12:15:00Z"
  }
  ```

- `GET /v1/certificates/generate-csr` - Generate a test CSR (for development)

## Configuration

### Environment Variables

- `KMS_KEY_ID` - AWS KMS key ID or alias (required)
- `AWS_REGION` - AWS region (default: us-east-1)
- `CA_CERT_FILE` - Path to CA certificate file (optional, will create if not exists)
- `TRUST_POLICIES_FILE` - Path to trust policies JSON (default: /etc/builder-ca/policies.json)
- `PORT` - Service port (default: 8080)

### Trust Policy Structure

```json
{
  "name": "Policy name",
  "issuer": "https://token.issuer.url",
  "audience": ["optional", "audience", "values"],
  "required_claims": {
    "claim_name": "exact_value",
    "other_claim": ["one_of", "these_values"],
    "wildcard_claim": "prefix*"
  },
  "permissions": ["build", "push", "deploy"]
}
```

### Certificate Extensions

The service embeds OIDC claims as X.509 extensions using these OIDs:
- `1.3.6.1.4.1.60000.1` - OIDC Issuer
- `1.3.6.1.4.1.60000.2` - OIDC Subject
- `1.3.6.1.4.1.60000.3` - Repository (full path, e.g., "owner/repo")
- `1.3.6.1.4.1.60000.4` - Pipeline
- `1.3.6.1.4.1.60000.5` - Repository Owner (organization/owner)

The repository owner is also embedded in the certificate's Organization field for multi-tenant support.

## Security Considerations

1. **Key Security**: CA private key never leaves AWS KMS (FIPS 140-2 Level 3)
2. **Short-lived Certificates**: 15-minute lifetime eliminates need for revocation
3. **Zero Trust**: Every certificate includes verified OIDC claims
4. **Audit Trail**: All certificate issuance logged with claims
5. **Network Security**: Use TLS for the CA service itself in production

## Production Deployment

### Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: builder-ca
spec:
  replicas: 2
  template:
    spec:
      serviceAccountName: builder-ca
      containers:
      - name: ca
        image: your-registry/builder-ca:latest
        env:
        - name: KMS_KEY_ID
          value: "alias/docker-builder-ca"
        - name: AWS_REGION
          value: "us-east-1"
        volumeMounts:
        - name: policies
          mountPath: /etc/builder-ca
          readOnly: true
      volumes:
      - name: policies
        configMap:
          name: trust-policies
```

### AWS IAM Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Sign",
        "kms:GetPublicKey",
        "kms:DescribeKey"
      ],
      "Resource": "arn:aws:kms:region:account:key/*"
    }
  ]
}
```

## Monitoring

The service logs all operations in JSON format. Key events:
- Certificate issuance with OIDC claims
- Authentication failures
- Policy violations
- KMS signing operations

## Development

### Running Tests
```bash
go test ./...
```

### Building Locally
```bash
go build -o builder-ca ./cmd/server
```

### Testing with Mock OIDC
```bash
# Generate test CSR
openssl req -new -newkey rsa:2048 -nodes \
  -keyout test.key -out test.csr \
  -subj "/CN=test/O=Test"

# Get test token (use your CI's OIDC endpoint)
TOKEN="your-oidc-token"

# Request certificate
curl -X POST http://localhost:8080/v1/certificates \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"csr\": \"$(cat test.csr)\"}"
```

## License

MIT

## Contributing

Pull requests welcome! Please include tests for new features.
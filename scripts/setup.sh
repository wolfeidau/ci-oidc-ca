#!/bin/bash

set -e

echo "🔧 Docker Builder CA - Setup Script"
echo "===================================="

# Check for required tools
command -v aws >/dev/null 2>&1 || { echo "❌ AWS CLI is required but not installed."; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "❌ jq is required but not installed."; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "❌ curl is required but not installed."; exit 1; }

# Configuration
AWS_REGION=${AWS_REGION:-us-east-1}
KEY_ALIAS=${KEY_ALIAS:-alias/docker-builder-ca}
SERVICE_URL=${SERVICE_URL:-http://localhost:8080}

echo "📍 Region: $AWS_REGION"
echo ""

# Step 1: Create KMS key
echo "1️⃣  Creating KMS key for CA..."
KEY_POLICY=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Enable IAM User Permissions",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):root"
      },
      "Action": "kms:*",
      "Resource": "*"
    },
    {
      "Sid": "Allow CA service to use the key",
      "Effect": "Allow",
      "Principal": {
        "AWS": "*"
      },
      "Action": [
        "kms:Sign",
        "kms:GetPublicKey",
        "kms:DescribeKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "kms:ViaService": "kms.$AWS_REGION.amazonaws.com"
        }
      }
    }
  ]
}
EOF
)

# Check if key alias already exists
if aws kms describe-key --key-id "$KEY_ALIAS" --region "$AWS_REGION" >/dev/null 2>&1; then
    echo "ℹ️  Key alias $KEY_ALIAS already exists"
    KMS_KEY_ID=$(aws kms describe-key --key-id "$KEY_ALIAS" --region "$AWS_REGION" --query 'KeyMetadata.KeyId' --output text)
else
    # Create the key
    KMS_KEY_ID=$(aws kms create-key \
        --key-policy "$KEY_POLICY" \
        --key-usage SIGN_VERIFY \
        --key-spec RSA_2048 \
        --region "$AWS_REGION" \
        --description "Docker Builder CA signing key" \
        --query 'KeyMetadata.KeyId' \
        --output text)
    
    echo "✅ Created KMS key: $KMS_KEY_ID"
    
    # Create alias
    aws kms create-alias \
        --alias-name "$KEY_ALIAS" \
        --target-key-id "$KMS_KEY_ID" \
        --region "$AWS_REGION"
    
    echo "✅ Created alias: $KEY_ALIAS"
fi

# Step 2: Export environment variables
echo ""
echo "2️⃣  Setting up environment..."
cat > .env <<EOF
KMS_KEY_ID=$KMS_KEY_ID
AWS_REGION=$AWS_REGION
EOF

echo "✅ Created .env file"

# Step 3: Build and start the service
echo ""
echo "3️⃣  Building and starting the service..."
docker-compose up -d --build

# Wait for service to be healthy
echo "⏳ Waiting for service to be healthy..."
for i in {1..30}; do
    if curl -sf "$SERVICE_URL/health" >/dev/null; then
        echo "✅ Service is healthy"
        break
    fi
    sleep 2
done

# Step 4: Test the service
echo ""
echo "4️⃣  Testing the service..."

# Get CA certificate
echo "📥 Downloading CA certificate..."
curl -s "$SERVICE_URL/ca-cert" > ca-cert.pem
echo "✅ CA certificate saved to ca-cert.pem"

# Test with a mock OIDC token (this will fail but demonstrates the flow)
echo ""
echo "📝 Testing certificate issuance (with mock token)..."
echo "Note: This will fail with 'unauthorized' as we're using a mock token"
echo ""

# Generate a test CSR
cat > test-csr.sh <<'SCRIPT'
#!/bin/bash
# Generate a test private key and CSR
openssl req -new -newkey rsa:2048 -nodes -keyout test-key.pem -out test-csr.pem -subj "/CN=test-client/O=Docker Builder Test"
cat test-csr.pem
SCRIPT

chmod +x test-csr.sh
TEST_CSR=$(./test-csr.sh 2>/dev/null | grep -v "^Generating" | grep -v "^-----")

# Try to request a certificate (will fail without valid OIDC token)
RESPONSE=$(curl -s -X POST "$SERVICE_URL/v1/certificates" \
    -H "Authorization: Bearer mock-token" \
    -H "Content-Type: application/json" \
    -d "{\"csr\": \"$(cat test-csr.pem)\"}" || true)

echo "Response: $RESPONSE"

echo ""
echo "========================================"
echo "✅ Setup complete!"
echo ""
echo "📚 Next steps:"
echo "1. Configure your CI/CD system to obtain OIDC tokens"
echo "2. Update configs/policies.json with your trust policies"
echo "3. Use the OIDC token to request certificates:"
echo ""
echo "   curl -X POST $SERVICE_URL/v1/certificates \\"
echo "     -H \"Authorization: Bearer \$OIDC_TOKEN\" \\"
echo "     -H \"Content-Type: application/json\" \\"
echo "     -d '{\"csr\": \"...\"}'"
echo ""
echo "📊 View logs:"
echo "   docker-compose logs -f builder-ca"
echo ""
echo "🛑 Stop the service:"
echo "   docker-compose down"
echo ""
echo "KMS Key ID: $KMS_KEY_ID"
echo "Service URL: $SERVICE_URL"
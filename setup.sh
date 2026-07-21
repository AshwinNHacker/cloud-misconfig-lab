#!/bin/bash
# Cloud Misconfiguration Lab - Setup Script
# Usage: ./setup.sh [aws|azure|all]

set -e

MODE="${1:-all}"
PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=============================================="
echo "  Cloud Misconfiguration Lab - Setup"
echo "=============================================="

# Check prerequisites
check_prereq() {
    local cmd=$1
    local name=$2
    if ! command -v "$cmd" &> /dev/null; then
        echo "[-] ERROR: $name is not installed. Please install it first."
        exit 1
    fi
    echo "[+] $name found: $(which $cmd)"
}

echo ""
echo "[+] Checking prerequisites..."
check_prereq terraform "Terraform"
check_prereq python3 "Python 3"
check_prereq pip3 "pip3"

if [ "$MODE" == "aws" ] || [ "$MODE" == "all" ]; then
    check_prereq aws "AWS CLI"
fi

if [ "$MODE" == "azure" ] || [ "$MODE" == "all" ]; then
    check_prereq az "Azure CLI"
fi

# Install Python dependencies
echo ""
echo "[+] Installing Python dependencies..."
cd "$PROJECT_DIR/exploit-scripts"
pip3 install -r requirements.txt

# Deploy AWS Lab
if [ "$MODE" == "aws" ] || [ "$MODE" == "all" ]; then
    echo ""
    echo "=============================================="
    echo "  Deploying AWS Lab"
    echo "=============================================="
    cd "$PROJECT_DIR/aws-lab"

    echo "[+] Initializing Terraform..."
    terraform init

    echo "[+] Planning deployment..."
    terraform plan -out=tfplan

    echo "[+] Applying Terraform configuration..."
    terraform apply tfplan

    echo ""
    echo "[+] AWS Lab deployed successfully!"
    echo "[+] Outputs:"
    terraform output
fi

# Deploy Azure Lab
if [ "$MODE" == "azure" ] || [ "$MODE" == "all" ]; then
    echo ""
    echo "=============================================="
    echo "  Deploying Azure Lab"
    echo "=============================================="
    cd "$PROJECT_DIR/azure-lab"

    echo "[+] Initializing Terraform..."
    terraform init

    echo "[+] Applying Terraform configuration..."
    terraform apply -auto-approve

    echo ""
    echo "[+] Azure Lab deployed successfully!"
    echo "[+] Outputs:"
    terraform output
fi

echo ""
echo "=============================================="
echo "  Setup Complete!"
echo "=============================================="
echo ""
echo "Next steps:"
echo "  1. Review the outputs above for target information"
echo "  2. Run reconnaissance: python3 exploit-scripts/reconnaissance.py"
echo "  3. Follow the writeup in docs/writeup.md"
echo ""
echo "⚠️  IMPORTANT: Run cleanup.sh when finished to avoid charges!"

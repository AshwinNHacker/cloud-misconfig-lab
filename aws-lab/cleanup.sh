#!/bin/bash
# AWS Lab Cleanup Script
# Destroys all Terraform-managed resources

set -e

echo "[+] Destroying AWS lab resources..."
cd "$(dirname "$0")"
terraform destroy -auto-approve

echo "[+] Cleanup complete!"

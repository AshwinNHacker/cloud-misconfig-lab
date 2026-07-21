#!/bin/bash
# Azure Lab Cleanup Script
set -e

echo "[+] Destroying Azure lab resources..."
cd "$(dirname "$0")"
terraform destroy -auto-approve

echo "[+] Azure cleanup complete!"

#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./setup_server.sh" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"${REPO_ROOT}/scripts/install_email_security_app.sh"
"${REPO_ROOT}/scripts/install_cve_intel_api.sh"

echo "All services installed. Create real .env files before starting public traffic."

#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./scripts/install_cve_intel_api.sh" >&2
  exit 1
fi

APP_USER="${APP_USER:-appuser}"
APP_NAME="${APP_NAME:-cve-intel-api}"
APP_DIR="/var/www/${APP_NAME}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

apt-get update
apt-get install -y python3 python3-venv python3-pip nginx jq curl rsync

install -d -o "${APP_USER}" -g "${APP_USER}" "${APP_DIR}"
rsync -a --delete \
  --exclude '.env' --exclude 'venv' --exclude '__pycache__' \
  "${REPO_ROOT}/apps/cve-intel-api/" "${APP_DIR}/"
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

sudo -u "${APP_USER}" python3 -m venv "${APP_DIR}/venv"
sudo -u "${APP_USER}" "${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt"

install -m 0644 "${REPO_ROOT}/config/systemd/cve_api.service" /etc/systemd/system/cve_api.service
systemctl daemon-reload
systemctl enable --now cve_api.service

install -m 0644 "${REPO_ROOT}/config/nginx/security-sites.conf" /etc/nginx/sites-available/security-sites.conf
ln -sfn /etc/nginx/sites-available/security-sites.conf /etc/nginx/sites-enabled/security-sites.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

echo "CVE intel API installed at ${APP_DIR}. Create ${APP_DIR}/.env from apps/cve-intel-api/.env.example."

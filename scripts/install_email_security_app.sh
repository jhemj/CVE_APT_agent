#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./scripts/install_email_security_app.sh" >&2
  exit 1
fi

APP_USER="${APP_USER:-appuser}"
APP_NAME="${APP_NAME:-email-security-app}"
APP_DIR="/var/www/${APP_NAME}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

apt-get update
apt-get install -y python3 python3-venv python3-pip nginx nodejs npm jq curl rsync clamav clamav-daemon

install -d -o "${APP_USER}" -g "${APP_USER}" "${APP_DIR}"
rsync -a --delete \
  --exclude '.env' --exclude 'venv' --exclude 'node_modules' --exclude '__pycache__' \
  "${REPO_ROOT}/apps/email-security-app/" "${APP_DIR}/"
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

sudo -u "${APP_USER}" python3 -m venv "${APP_DIR}/venv"
sudo -u "${APP_USER}" "${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt"
sudo -u "${APP_USER}" npm --prefix "${APP_DIR}" install

npm install -g pm2
sudo -u "${APP_USER}" env EMAIL_APP_DIR="${APP_DIR}" pm2 start "${REPO_ROOT}/ecosystem.config.cjs"
sudo -u "${APP_USER}" pm2 save
pm2 startup systemd -u "${APP_USER}" --hp "/home/${APP_USER}" || true

install -m 0644 "${REPO_ROOT}/config/nginx/security-sites.conf" /etc/nginx/sites-available/security-sites.conf
ln -sfn /etc/nginx/sites-available/security-sites.conf /etc/nginx/sites-enabled/security-sites.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

install -m 0755 "${REPO_ROOT}/config/scripts/update_cf_ufw.sh" /usr/local/sbin/update_cf_ufw.sh
install -m 0755 "${REPO_ROOT}/config/scripts/update_dns.sh" /usr/local/sbin/update_dns.sh

echo "Email security app installed at ${APP_DIR}. Create ${APP_DIR}/.env from apps/email-security-app/.env.example."

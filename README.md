# Home Server Backup

Public-safe backup of two home-server services originally running on Ubuntu 24.04.

## Contents

- `apps/email-security-app`: Flask email/security analysis app plus Node spam scanner service.
- `apps/cve-intel-api`: FastAPI/Uvicorn CVE intelligence API.
- `config/nginx`: nginx server blocks for example hostnames.
- `config/systemd/cve_api.service`: systemd unit for the CVE API.
- `config/scripts`: Cloudflare UFW and dynamic DNS helper scripts.
- `ecosystem.config.cjs`: PM2 definition for `spamscanner-service`.
- `setup_server.sh`: best-effort Ubuntu setup script.
- `apps/cve-intel-api/cve_database.sample.csv`: public-safe sample data. Runtime data should be generated or copied privately as `cve_database.csv`.
- `private-data/`: local-only original DB/data files, ignored by Git.

## Secrets

Real `.env` files and API keys were intentionally removed. Copy the examples before deployment:

```bash
cp apps/email-security-app/.env.example apps/email-security-app/.env
cp apps/cve-intel-api/.env.example apps/cve-intel-api/.env
cp config/scripts/update_dns.env.example config/scripts/update_dns.env
```

Fill in the values locally on the server. Do not commit real keys.

## Restore

Install both services from the repository root:

```bash
sudo ./setup_server.sh
```

Install only one service:

```bash
sudo ./scripts/install_email_security_app.sh
sudo ./scripts/install_cve_intel_api.sh
```

The email security script installs Flask dependencies, Node spam scanner dependencies, PM2, nginx config, and helper scripts. The CVE script installs FastAPI dependencies, systemd service config, and nginx config.

Replace `example.com`, `security.example.com`, and `cve.example.com` before deployment. TLS certificates are expected at the Let's Encrypt paths referenced in `config/nginx/security-sites.conf`; run Certbot separately if this is a new host.

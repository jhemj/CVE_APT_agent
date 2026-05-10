# CVE APT Agent

Public-safe server backup for two small security services:

- an email security analysis app
- a CVE intelligence API

The repository includes application code, nginx/systemd/PM2 configuration, and simple Ubuntu setup scripts.

## Layout

- `apps/email-security-app`: Flask email analysis API and Node spam scanner service.
- `apps/cve-intel-api`: FastAPI/Uvicorn CVE enrichment API.
- `config/nginx`: example nginx reverse proxy config.
- `config/systemd`: systemd unit for the CVE API.
- `config/scripts`: Cloudflare DNS/UFW helper scripts.
- `scripts`: per-service install scripts.
- `setup_server.sh`: installs both services.
- `private-data/`: local-only original env/data files. This directory is ignored by Git.

## Setup

Install both services:

```bash
sudo ./setup_server.sh
```

Install one service:

```bash
sudo ./scripts/install_email_security_app.sh
sudo ./scripts/install_cve_intel_api.sh
```

Before running in production, copy and fill the example env files:

```bash
cp apps/email-security-app/.env.example apps/email-security-app/.env
cp apps/cve-intel-api/.env.example apps/cve-intel-api/.env
cp config/scripts/update_dns.env.example config/scripts/update_dns.env
```

Replace `example.com`, `security.example.com`, and `cve.example.com` in `config/nginx/security-sites.conf` and DNS helper settings before deployment.

## Data And Secrets

Real `.env` files, API keys, DB files, logs, and generated CVE data are not committed. The public repo only includes `.env.example` files and `apps/cve-intel-api/cve_database.sample.csv`.

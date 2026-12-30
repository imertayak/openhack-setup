---
name: sensitive-exposure
description: "Use to detect exposed secrets, configuration files, backups, database dumps, debug/config pages and sensitive data in responses during authorized black-box scans, with strict markers to avoid false positives."
---

# Sensitive data and exposure checklist

## Checks

- Source-control metadata: `.git/HEAD`, `.git/config`, `.svn/entries`, `.hg/requires`.
- Environment/config files: `.env*`, `config.{json,yml,yaml,php,xml}`, `appsettings*.json`, `web.config`, `credentials.json`, `terraform.tfstate`.
- Keys/credentials: `.ssh/id_rsa`, `*.pem`, `id_rsa`, `.aws/credentials`, `.kube/config`.
- Backups/dumps: `*.sql`, `backup.zip/tar.gz`, `db.sql`, `index.php.bak`, `config.bak`, `.old`, `~`.
- Debug/ops: `/actuator/*`, `/server-status`, `/phpinfo.php`, `/debug`, `/metrics`, `/jolokia`.
- Data in responses: private key blocks, AWS access keys, DB connection strings with credentials, JWTs, high-entropy API keys/secrets (redacted in evidence).
- High-value surfaces: admin/panel, config/settings, dashboards, login/auth pages, API docs, GraphQL, upload/export pages.

## Gates

- A file exposure requires HTTP 200 + strict content marker (not merely a 200 soft-404 or SPA shell).
- Redact secrets in evidence; record only enough to prove exposure.
- High-value surface discovery is informational (`info`/`low`); do not call an admin login page a vulnerability.
- Not soft-404: compare against random nonexistent path baseline.

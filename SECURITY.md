# Security policy

The latest preview is the active testing target. Older snapshots have no maintenance commitment.

## Report privately

Use **Security → Report a vulnerability** on GitHub if available. Otherwise request a private contact channel from the maintainer without disclosing details. Do not post sensitive reports in issues or pull requests. Include the affected version, platform, impact and minimal steps using synthetic data. Remove credentials, hostnames, file paths and personal records.

If a credential was disclosed, revoke it at its source, rotate it and review use before reconnecting.

## Operating boundary

Treat the index, query results, backups and logs as confidential plaintext. Exclude sensitive input before indexing. Redaction cannot guarantee removal of all personal data. Use a separate account and profile for each trust boundary.

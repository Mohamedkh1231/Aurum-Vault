# Security Policy

Aurum Vault is intended for local desktop use.

## Master password recovery

The app cannot recover a forgotten master password directly. It supports reset only through a recovery key that is generated when an account is created, when an older account logs in successfully, or when the user regenerates it from inside the vault.

Losing both the master password and recovery key means the encrypted vault cannot be recovered.

## Do not commit

Never commit generated vault data, recovery keys, logs, backups, user data, or encryption-related runtime files.

The `.gitignore` file excludes common runtime secrets and data files.

## Reporting issues

Open a GitHub issue if you find a bug. Do not include real passwords, vault files, recovery keys, or encryption keys in reports.

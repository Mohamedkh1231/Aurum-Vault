# Aurum Vault | Local Password Manager

A luxury-style local password manager built with Python, CustomTkinter, and encrypted local storage.

**Stack:** Python · CustomTkinter · Encrypted local storage

## Features

- Premium black-and-gold desktop interface
- User registration and login
- Encrypted local vault storage
- Recovery-key-based master password reset
- Automatic recovery-key creation for older accounts after successful login
- Add, search, copy, show/hide, edit, and delete password entries
- Strong password generator
- Local encrypted backups
- Clipboard auto-clear after copying passwords

## Forgot password behavior

Aurum Vault does **not** store your master password and cannot recover it directly.

When creating an account, the app shows a recovery key. Save this key somewhere safe.

If you forget your master password, you can reset it only with:

1. Your username
2. Your saved recovery key
3. A new strong master password

If you created an account before recovery-key support was added, log in once with your current master password. The app will create and show a recovery key automatically.

If you lose both your master password and recovery key, the encrypted vault cannot be recovered. This is intentional security behavior.

## Requirements

- Python 3.10 or newer
- pip

## Install

```bash
git clone https://github.com/Mohamedkh1231/Aurum-Vault.git
cd Aurum-Vault
```


```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Then install dependencies:

```bash
pip install -r requirements.txt
```

## Run

```bash
python aurum_vault.py
```

## Security note

This project has not been independently security audited. Do not treat it as a verified production password manager.


Do not upload generated runtime files such as vault data, key files, logs, backups, or user data. They are excluded in `.gitignore`.

## License

MIT License.

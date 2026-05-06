"""Secure Password Manager - Single File Edition

A luxury-styled CustomTkinter desktop password manager packaged as one Python file.

Install requirements before running:
    pip install customtkinter cryptography

Run:
    python secure_password_manager_luxury.py

Data is stored locally in ~/.secure_password_manager by default. Set the
SPM_DATA_DIR environment variable to choose another data directory.

Important: if you forget your master password, your vault cannot be recovered
unless you saved your recovery key. This app never stores a plaintext password.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import string
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_NAME = "Aurum Vault"
DATA_ENV_VAR = "SPM_DATA_DIR"
DEFAULT_ITERATIONS = 600_000
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PASSWORD_SPECIALS = "!@#$%^&*()-_=+[]{};:,.?/"
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class PasswordManagerError(Exception):
    """Base exception for user-facing app errors."""


class AuthenticationError(PasswordManagerError):
    """Raised when authentication fails."""


class ValidationError(PasswordManagerError):
    """Raised when user input is invalid."""


class VaultError(PasswordManagerError):
    """Raised when encrypted vault data cannot be read or written."""


@dataclass(frozen=True)
class Session:
    """Authenticated user session.

    The Fernet key is derived from the user's master password at login time.
    The master password itself is never stored in memory by this class.
    """

    username: str
    email: str
    vault_key: bytes


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_data_dir() -> Path:
    configured = os.getenv(DATA_ENV_VAR)
    if configured:
        return Path(configured).expanduser().resolve()
    return Path.home() / ".secure_password_manager"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode("ascii"))


def _pbkdf2(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValidationError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def hash_master_password(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> str:
    return _b64(_pbkdf2(password, salt, iterations))


def verify_master_password(password: str, salt: bytes, expected_hash: str, iterations: int) -> bool:
    try:
        candidate = hash_master_password(password, salt, iterations)
        return secrets.compare_digest(candidate, expected_hash)
    except Exception:
        return False


def derive_fernet_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    return base64.urlsafe_b64encode(_pbkdf2(password, salt, iterations))


def validate_username(username: str) -> None:
    if not USERNAME_RE.match(username or ""):
        raise ValidationError("Username must be 3-32 characters using letters, numbers, dots, hyphens, or underscores.")


def validate_email(email: str) -> None:
    if not EMAIL_RE.match(email or ""):
        raise ValidationError("Enter a valid email address.")


def password_strength(password: str) -> Tuple[int, List[str]]:
    """Return a score from 0-5 and a list of improvement messages."""
    score = 0
    suggestions: List[str] = []

    if len(password) >= 12:
        score += 1
    else:
        suggestions.append("Use at least 12 characters.")

    if any(c.islower() for c in password):
        score += 1
    else:
        suggestions.append("Add a lowercase letter.")

    if any(c.isupper() for c in password):
        score += 1
    else:
        suggestions.append("Add an uppercase letter.")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        suggestions.append("Add a number.")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        suggestions.append("Add a symbol.")

    return score, suggestions


def validate_master_password(password: str) -> None:
    score, suggestions = password_strength(password)
    if score < 5:
        raise ValidationError("Master password is too weak. " + " ".join(suggestions))


def generate_password(length: int = 20) -> str:
    """Generate a strong random password with every required character class."""
    if length < 12:
        raise ValidationError("Generated password length must be at least 12.")

    alphabet = string.ascii_letters + string.digits + PASSWORD_SPECIALS
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        score, _ = password_strength(password)
        if score == 5:
            return password


def generate_recovery_key() -> str:
    """Create a human-friendly one-time recovery key.

    The recovery key is shown only once. A hash is stored for validation, and
    the vault key is encrypted with it so the master password can be reset.
    """
    groups = ["".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(4)) for _ in range(8)]
    return "AV-" + "-".join(groups)


def normalize_recovery_key(recovery_key: str) -> str:
    """Normalize user-entered recovery keys without weakening validation."""
    return (recovery_key or "").strip().upper().replace(" ", "-")


class VaultService:
    """Encrypted local storage for users and vault entries."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.vault_dir = self.data_dir / "vaults"
        self.backup_dir = self.data_dir / "backups"
        self.users_file = self.data_dir / "users.json"
        self._ensure_directories()

    def _ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        if not self.users_file.exists():
            self._atomic_json_write(self.users_file, {"users": {}})
        self._restrict_permissions(self.data_dir)

    @staticmethod
    def _restrict_permissions(path: Path) -> None:
        try:
            if os.name != "nt":
                path.chmod(0o700 if path.is_dir() else 0o600)
        except OSError:
            # Permission hardening can fail on some filesystems; app remains usable.
            pass

    def _load_users(self) -> Dict[str, Any]:
        try:
            with self.users_file.open("r", encoding="utf-8") as file:
                payload = json.load(file)
            return payload.get("users", {})
        except json.JSONDecodeError as exc:
            raise VaultError("users.json is corrupted.") from exc

    def _save_users(self, users: Dict[str, Any]) -> None:
        self._atomic_json_write(self.users_file, {"users": users})

    def _atomic_json_write(self, path: Path, payload: Dict[str, Any]) -> None:
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with tmp_path.open("w", encoding="utf-8") as file:
            json.dump(payload, file, indent=2, sort_keys=True)
        tmp_path.replace(path)
        self._restrict_permissions(path)

    def _vault_path(self, username: str) -> Path:
        validate_username(username)
        return self.vault_dir / f"{username}.vault"

    def user_exists(self, username: str) -> bool:
        try:
            validate_username(username)
        except ValidationError:
            return False
        return username in self._load_users()

    def _wrap_vault_key(self, vault_key: bytes, password_or_recovery_key: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> str:
        wrapping_key = derive_fernet_key(password_or_recovery_key, salt, iterations)
        return Fernet(wrapping_key).encrypt(vault_key).decode("utf-8")

    def _unwrap_vault_key(self, wrapped_vault_key: str, password_or_recovery_key: str, salt: bytes, iterations: int) -> bytes:
        wrapping_key = derive_fernet_key(password_or_recovery_key, salt, iterations)
        try:
            return Fernet(wrapping_key).decrypt(wrapped_vault_key.encode("utf-8"))
        except InvalidToken as exc:
            raise AuthenticationError("The password or recovery key is incorrect.") from exc

    def _profile_vault_key(self, profile: Dict[str, Any], master_password: str) -> bytes:
        """Return the vault encryption key for both current and legacy profiles."""
        iterations = int(profile.get("iterations", DEFAULT_ITERATIONS))
        if profile.get("master_wrapped_vault_key") and profile.get("master_kdf_salt"):
            return self._unwrap_vault_key(
                profile["master_wrapped_vault_key"],
                master_password,
                _unb64(profile["master_kdf_salt"]),
                iterations,
            )

        # Legacy profiles derived the vault key directly from the master password.
        return derive_fernet_key(master_password, _unb64(profile["vault_salt"]), iterations)

    def register_user(self, username: str, email: str, master_password: str) -> str:
        username = username.strip()
        email = email.strip().lower()
        validate_username(username)
        validate_email(email)
        validate_master_password(master_password)

        users = self._load_users()
        if username in users:
            raise ValidationError("That username already exists.")

        auth_salt = secrets.token_bytes(16)
        master_kdf_salt = secrets.token_bytes(16)
        recovery_salt = secrets.token_bytes(16)
        recovery_key = generate_recovery_key()
        vault_key = Fernet.generate_key()
        created_at = utc_now_iso()
        users[username] = {
            "email": email,
            "auth_salt": _b64(auth_salt),
            "auth_hash": hash_master_password(master_password, auth_salt),
            "master_kdf_salt": _b64(master_kdf_salt),
            "master_wrapped_vault_key": self._wrap_vault_key(vault_key, master_password, master_kdf_salt),
            "recovery_salt": _b64(recovery_salt),
            "recovery_hash": hash_master_password(recovery_key, recovery_salt),
            "recovery_wrapped_vault_key": self._wrap_vault_key(vault_key, recovery_key, recovery_salt),
            "iterations": DEFAULT_ITERATIONS,
            "created_at": created_at,
            "updated_at": created_at,
            "security_model": 2,
        }
        self._save_users(users)

        session = Session(username=username, email=email, vault_key=vault_key)
        self._write_entries(session, [])
        return recovery_key

    def authenticate_user(self, username: str, master_password: str) -> Session:
        username = username.strip()
        validate_username(username)
        users = self._load_users()
        profile = users.get(username)
        if not profile:
            raise AuthenticationError("Invalid username or password.")

        iterations = int(profile.get("iterations", DEFAULT_ITERATIONS))
        auth_salt = _unb64(profile["auth_salt"])
        if not verify_master_password(master_password, auth_salt, profile["auth_hash"], iterations):
            raise AuthenticationError("Invalid username or password.")

        vault_key = self._profile_vault_key(profile, master_password)
        session = Session(username=username, email=profile["email"], vault_key=vault_key)

        # Prove the vault key is valid before creating a session.
        self._read_entries(session)

        # Migrate older profiles to the safer wrapped-vault-key design at login.
        if not profile.get("master_wrapped_vault_key"):
            master_kdf_salt = secrets.token_bytes(16)
            profile["master_kdf_salt"] = _b64(master_kdf_salt)
            profile["master_wrapped_vault_key"] = self._wrap_vault_key(vault_key, master_password, master_kdf_salt, iterations)
            profile["security_model"] = 2
            profile["updated_at"] = utc_now_iso()
            self._save_users(users)

        return session

    def change_master_password(self, session: Session, current_password: str, new_password: str) -> Session:
        validate_master_password(new_password)
        users = self._load_users()
        profile = users.get(session.username)
        if not profile:
            raise AuthenticationError("User profile was not found.")

        iterations = int(profile.get("iterations", DEFAULT_ITERATIONS))
        if not verify_master_password(current_password, _unb64(profile["auth_salt"]), profile["auth_hash"], iterations):
            raise AuthenticationError("Current password is incorrect.")

        # Keep the same random vault key and simply wrap it with the new master password.
        # This avoids breaking the recovery key when the password is changed.
        auth_salt = secrets.token_bytes(16)
        master_kdf_salt = secrets.token_bytes(16)
        profile["auth_salt"] = _b64(auth_salt)
        profile["auth_hash"] = hash_master_password(new_password, auth_salt)
        profile["master_kdf_salt"] = _b64(master_kdf_salt)
        profile["master_wrapped_vault_key"] = self._wrap_vault_key(session.vault_key, new_password, master_kdf_salt, iterations)
        profile["security_model"] = 2
        profile["updated_at"] = utc_now_iso()
        self._save_users(users)
        return Session(username=session.username, email=session.email, vault_key=session.vault_key)

    def reset_master_password_with_recovery(self, username: str, recovery_key: str, new_password: str) -> Session:
        """Reset a forgotten master password with the saved recovery key.

        Without the recovery key, the encrypted vault remains unrecoverable by design.
        """
        username = username.strip()
        recovery_key = normalize_recovery_key(recovery_key)
        validate_username(username)
        validate_master_password(new_password)

        users = self._load_users()
        profile = users.get(username)
        if not profile:
            raise AuthenticationError("Username was not found in this device\'s local account registry. Register the account first, or use the same data folder where this account was created.")

        if not all(profile.get(field) for field in ("recovery_salt", "recovery_hash", "recovery_wrapped_vault_key")):
            raise AuthenticationError("This account does not have a saved recovery key. Log in with the current master password once, then click Recovery key to create one. If the master password is already forgotten and no recovery key was saved, the encrypted vault cannot be recovered.")

        iterations = int(profile.get("iterations", DEFAULT_ITERATIONS))
        recovery_salt = _unb64(profile["recovery_salt"])
        if not verify_master_password(recovery_key, recovery_salt, profile["recovery_hash"], iterations):
            raise AuthenticationError("Invalid username or recovery key.")

        vault_key = self._unwrap_vault_key(profile["recovery_wrapped_vault_key"], recovery_key, recovery_salt, iterations)
        session = Session(username=username, email=profile["email"], vault_key=vault_key)

        # Verify the recovered key can decrypt the vault before changing credentials.
        self._read_entries(session)

        auth_salt = secrets.token_bytes(16)
        master_kdf_salt = secrets.token_bytes(16)
        profile["auth_salt"] = _b64(auth_salt)
        profile["auth_hash"] = hash_master_password(new_password, auth_salt)
        profile["master_kdf_salt"] = _b64(master_kdf_salt)
        profile["master_wrapped_vault_key"] = self._wrap_vault_key(vault_key, new_password, master_kdf_salt, iterations)
        profile["security_model"] = 2
        profile["updated_at"] = utc_now_iso()
        self._save_users(users)
        return session

    def rotate_recovery_key(self, session: Session) -> str:
        """Generate a new recovery key and invalidate the old one."""
        users = self._load_users()
        profile = users.get(session.username)
        if not profile:
            raise AuthenticationError("User profile was not found.")

        iterations = int(profile.get("iterations", DEFAULT_ITERATIONS))
        recovery_salt = secrets.token_bytes(16)
        recovery_key = generate_recovery_key()
        profile["recovery_salt"] = _b64(recovery_salt)
        profile["recovery_hash"] = hash_master_password(recovery_key, recovery_salt)
        profile["recovery_wrapped_vault_key"] = self._wrap_vault_key(session.vault_key, recovery_key, recovery_salt, iterations)
        profile["security_model"] = 2
        profile["updated_at"] = utc_now_iso()
        self._save_users(users)
        return recovery_key

    def account_has_recovery_key(self, username: str) -> bool:
        """Return True when the account can reset a forgotten master password."""
        users = self._load_users()
        profile = users.get(username.strip())
        required_fields = ("recovery_salt", "recovery_hash", "recovery_wrapped_vault_key")
        return bool(profile and all(profile.get(field) for field in required_fields))


    def _fernet(self, session: Session) -> Fernet:
        return Fernet(session.vault_key)

    def _read_entries(self, session: Session) -> List[Dict[str, Any]]:
        path = self._vault_path(session.username)
        if not path.exists():
            return []
        try:
            encrypted = path.read_bytes()
            if not encrypted:
                return []
            decrypted = self._fernet(session).decrypt(encrypted)
            payload = json.loads(decrypted.decode("utf-8"))
            return payload.get("entries", [])
        except InvalidToken as exc:
            raise AuthenticationError("Vault could not be decrypted. Check the master password.") from exc
        except json.JSONDecodeError as exc:
            raise VaultError("Vault data is corrupted.") from exc

    def _write_entries(self, session: Session, entries: List[Dict[str, Any]]) -> None:
        path = self._vault_path(session.username)
        if path.exists() and path.stat().st_size > 0:
            self._create_backup(path, session.username)
        payload = {"entries": entries, "updated_at": utc_now_iso(), "version": 1}
        encrypted = self._fernet(session).encrypt(json.dumps(payload, indent=2).encode("utf-8"))
        tmp_path = path.with_suffix(".vault.tmp")
        tmp_path.write_bytes(encrypted)
        tmp_path.replace(path)
        self._restrict_permissions(path)
        self._cleanup_backups(session.username)

    def _create_backup(self, source: Path, username: str) -> None:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        backup = self.backup_dir / f"{username}_{timestamp}.vault.bak"
        shutil.copy2(source, backup)
        self._restrict_permissions(backup)

    def _cleanup_backups(self, username: str, keep_last: int = 10) -> None:
        backups = sorted(self.backup_dir.glob(f"{username}_*.vault.bak"), reverse=True)
        for backup in backups[keep_last:]:
            try:
                backup.unlink()
            except OSError:
                pass

    def list_entries(self, session: Session) -> List[Dict[str, Any]]:
        entries = self._read_entries(session)
        return sorted(entries, key=lambda item: item.get("updated_at", ""), reverse=True)

    def search_entries(self, session: Session, query: str) -> List[Dict[str, Any]]:
        query = (query or "").strip().lower()
        entries = self.list_entries(session)
        if not query:
            return entries
        return [
            entry for entry in entries
            if query in entry.get("title", "").lower()
            or query in entry.get("username", "").lower()
            or query in entry.get("url", "").lower()
            or query in entry.get("notes", "").lower()
        ]

    def get_entry(self, session: Session, entry_id: str) -> Dict[str, Any]:
        for entry in self._read_entries(session):
            if entry.get("id") == entry_id:
                return entry
        raise ValidationError("Entry was not found.")

    def save_entry(
        self,
        session: Session,
        *,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        entry_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        title = title.strip()
        username = username.strip()
        url = url.strip()
        notes = notes.strip()
        if not title:
            raise ValidationError("Title is required.")
        if not password:
            raise ValidationError("Password is required.")

        now = utc_now_iso()
        entries = self._read_entries(session)
        if entry_id:
            for entry in entries:
                if entry.get("id") == entry_id:
                    entry.update(
                        {
                            "title": title,
                            "username": username,
                            "password": password,
                            "url": url,
                            "notes": notes,
                            "updated_at": now,
                        }
                    )
                    self._write_entries(session, entries)
                    return entry
            raise ValidationError("Entry was not found.")

        entry = {
            "id": secrets.token_urlsafe(12),
            "title": title,
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "created_at": now,
            "updated_at": now,
        }
        entries.append(entry)
        self._write_entries(session, entries)
        return entry

    def delete_entry(self, session: Session, entry_id: str) -> None:
        entries = self._read_entries(session)
        new_entries = [entry for entry in entries if entry.get("id") != entry_id]
        if len(new_entries) == len(entries):
            raise ValidationError("Entry was not found.")
        self._write_entries(session, new_entries)

    def stats(self, session: Session) -> Dict[str, Any]:
        entries = self.list_entries(session)
        weak_count = sum(1 for entry in entries if password_strength(entry.get("password", ""))[0] < 4)
        return {
            "total": len(entries),
            "weak": weak_count,
            "backups": len(list(self.backup_dir.glob(f"{session.username}_*.vault.bak"))),
        }


# ======================== GUI APPLICATION ========================

import logging
import tkinter as tk
from tkinter import messagebox
from typing import Any, Dict, Optional

import customtkinter as ctk

logging.basicConfig(
    filename="password_manager.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

# Luxury visual palette. CustomTkinter accepts (light, dark) tuples, so the app
# still supports light/dark mode while keeping a premium black-and-gold identity.
LUX_BG = ("#F7F1E5", "#050505")
LUX_SURFACE = ("#FFFCF4", "#11100D")
LUX_SURFACE_2 = ("#F2E8D7", "#18140F")
LUX_SURFACE_3 = ("#E9DCC4", "#221B12")
LUX_BORDER = ("#C9A45C", "#8C6A2F")
LUX_BORDER_SOFT = ("#E3D0A7", "#3A2C16")
LUX_GOLD = ("#B9892F", "#D4AF37")
LUX_GOLD_HOVER = ("#A67623", "#B98C21")
LUX_TEXT = ("#17120A", "#F8EED9")
LUX_MUTED = ("#6D5E47", "#B9A887")
LUX_DANGER = ("#B42318", "#8B1E1E")
LUX_DANGER_HOVER = ("#8F1D16", "#6F1616")
LUX_SECONDARY = ("#E9DCC4", "#2C2418")
LUX_SECONDARY_HOVER = ("#D9C492", "#3A2C16")


class PasswordManagerApp(ctk.CTk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()
        self.service = VaultService()
        self.session: Optional[Session] = None
        self.active_entries: list[Dict[str, Any]] = []
        self.visible_passwords: set[str] = set()

        self.title(APP_NAME)
        self.geometry("1240x780")
        self.minsize(980, 650)
        self.configure(fg_color=LUX_BG)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.show_auth_screen()

    # ---------- shared helpers ----------
    def clear_window(self) -> None:
        for widget in self.winfo_children():
            widget.destroy()

    def show_error(self, title: str, exc: Exception | str) -> None:
        logging.exception("%s: %s", title, exc) if isinstance(exc, Exception) else logging.error("%s: %s", title, exc)
        messagebox.showerror(title, str(exc))

    def make_button(self, parent: ctk.CTkBaseClass, text: str, command, **kwargs) -> ctk.CTkButton:
        defaults = {
            "height": 42,
            "corner_radius": 16,
            "font": ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            "fg_color": LUX_GOLD,
            "hover_color": LUX_GOLD_HOVER,
            "text_color": ("#1A1205", "#1A1205"),
            "border_width": 1,
            "border_color": LUX_BORDER,
        }
        defaults.update(kwargs)
        return ctk.CTkButton(parent, text=text, command=command, **defaults)

    def make_entry(self, parent: ctk.CTkBaseClass, placeholder_text: str, **kwargs) -> ctk.CTkEntry:
        defaults = {
            "placeholder_text": placeholder_text,
            "height": 46,
            "corner_radius": 16,
            "fg_color": ("#FFF8EA", "#0D0B08"),
            "border_width": 1,
            "border_color": LUX_BORDER_SOFT,
            "text_color": LUX_TEXT,
            "placeholder_text_color": LUX_MUTED,
            "font": ctk.CTkFont(family="Segoe UI", size=13),
        }
        defaults.update(kwargs)
        return ctk.CTkEntry(parent, **defaults)

    # ---------- auth screen ----------
    def show_auth_screen(self) -> None:
        self.clear_window()
        self.session = None
        self.visible_passwords.clear()
        self.configure(fg_color=LUX_BG)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        page = ctk.CTkFrame(self, corner_radius=0, fg_color=LUX_BG)
        page.grid(row=0, column=0, sticky="nsew")
        page.grid_columnconfigure(0, weight=1)
        page.grid_columnconfigure(1, weight=1)
        page.grid_rowconfigure(0, weight=1)

        hero = ctk.CTkFrame(page, corner_radius=0, fg_color=("#EFE3C8", "#070604"))
        hero.grid(row=0, column=0, sticky="nsew")
        hero.grid_rowconfigure(0, weight=1)
        hero.grid_columnconfigure(0, weight=1)

        hero_card = ctk.CTkFrame(
            hero,
            corner_radius=30,
            fg_color=("#FFF9ED", "#11100D"),
            border_width=1,
            border_color=LUX_BORDER,
        )
        hero_card.grid(row=0, column=0, padx=56, pady=56, sticky="nsew")
        hero_card.grid_columnconfigure(0, weight=1)
        hero_card.grid_rowconfigure(7, weight=1)

        badge = ctk.CTkLabel(
            hero_card,
            text="PRIVATE  •  ENCRYPTED  •  LOCAL",
            height=32,
            corner_radius=16,
            fg_color=("#F3E2B9", "#241B0C"),
            text_color=LUX_GOLD,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
        )
        badge.grid(row=0, column=0, padx=34, pady=(36, 18), sticky="w")

        ctk.CTkLabel(
            hero_card,
            text="Aurum Vault",
            justify="left",
            text_color=LUX_TEXT,
            font=ctk.CTkFont(family="Georgia", size=46, weight="bold"),
        ).grid(row=1, column=0, padx=34, sticky="w")
        ctk.CTkLabel(
            hero_card,
            text="Luxury password management with encrypted local storage, polished controls, and a premium black-and-gold interface.",
            wraplength=470,
            justify="left",
            font=ctk.CTkFont(family="Segoe UI", size=15),
            text_color=LUX_MUTED,
        ).grid(row=2, column=0, padx=34, pady=(10, 28), sticky="w")

        feature_grid = ctk.CTkFrame(hero_card, fg_color="transparent")
        feature_grid.grid(row=3, column=0, padx=28, pady=(0, 18), sticky="ew")
        feature_grid.grid_columnconfigure((0, 1), weight=1)
        features = [
            ("◆", "Encrypted vault", "Every user's vault is encrypted locally."),
            ("◇", "Recovery key", "Reset access only if you saved your key."),
            ("✦", "Elegant search", "Find credentials instantly."),
            ("✧", "Secure generator", "Create strong passwords on demand."),
        ]
        for i, (icon, title, text) in enumerate(features):
            tile = ctk.CTkFrame(
                feature_grid,
                corner_radius=18,
                fg_color=("#F8EBCF", "#17130D"),
                border_width=1,
                border_color=LUX_BORDER_SOFT,
            )
            tile.grid(row=i // 2, column=i % 2, padx=6, pady=6, sticky="nsew")
            tile.grid_columnconfigure(1, weight=1)
            ctk.CTkLabel(tile, text=icon, text_color=LUX_GOLD, font=ctk.CTkFont(size=22, weight="bold")).grid(row=0, column=0, padx=(16, 10), pady=16)
            ctk.CTkLabel(tile, text=title, text_color=LUX_TEXT, font=ctk.CTkFont(size=13, weight="bold")).grid(row=0, column=1, padx=(0, 14), pady=(12, 0), sticky="sw")
            ctk.CTkLabel(tile, text=text, text_color=LUX_MUTED, wraplength=170, justify="left", font=ctk.CTkFont(size=11)).grid(row=1, column=1, padx=(0, 14), pady=(0, 12), sticky="nw")

        ctk.CTkLabel(
            hero_card,
            text="Built for a professional GitHub portfolio: refined layout, one-file runtime, and clean local data handling.",
            wraplength=460,
            justify="left",
            text_color=LUX_MUTED,
            font=ctk.CTkFont(size=12),
        ).grid(row=8, column=0, padx=34, pady=(0, 34), sticky="sw")

        auth_container = ctk.CTkFrame(page, corner_radius=0, fg_color=LUX_BG)
        auth_container.grid(row=0, column=1, sticky="nsew")
        auth_container.grid_columnconfigure(0, weight=1)
        auth_container.grid_rowconfigure(0, weight=1)

        outer = ctk.CTkFrame(auth_container, corner_radius=34, fg_color=("#E6D2A8", "#2A1E0C"))
        outer.grid(row=0, column=0, padx=52, pady=52)
        outer.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(
            outer,
            width=500,
            corner_radius=32,
            fg_color=LUX_SURFACE,
            border_width=1,
            border_color=LUX_BORDER,
        )
        card.grid(row=0, column=0, padx=2, pady=2)
        card.grid_columnconfigure(0, weight=1)

        self.auth_mode = tk.StringVar(value="Login")
        segmented = ctk.CTkSegmentedButton(
            card,
            values=["Login", "Register"],
            variable=self.auth_mode,
            command=lambda _: self.render_auth_form(card),
            height=42,
            corner_radius=18,
            selected_color=LUX_GOLD,
            selected_hover_color=LUX_GOLD_HOVER,
            unselected_color=LUX_SURFACE_2,
            unselected_hover_color=LUX_SURFACE_3,
            text_color=("#1A1205", "#1A1205"),
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
        )
        segmented.grid(row=0, column=0, padx=38, pady=(38, 22), sticky="ew")
        self.render_auth_form(card)

    def render_auth_form(self, card: ctk.CTkFrame) -> None:
        for child in card.grid_slaves():
            info = child.grid_info()
            if int(info.get("row", 0)) > 0:
                child.destroy()

        is_login = self.auth_mode.get() == "Login"
        title = "Welcome back" if is_login else "Create account"
        subtitle = "Unlock your encrypted vault." if is_login else "Start with a strong master password."

        ctk.CTkLabel(card, text=title, text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=28, weight="bold")).grid(
            row=1, column=0, padx=34, sticky="w"
        )
        ctk.CTkLabel(
            card,
            text=subtitle,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=LUX_MUTED,
        ).grid(row=2, column=0, padx=34, pady=(4, 20), sticky="w")

        username = self.make_entry(card, "Username")
        username.grid(row=3, column=0, padx=34, pady=8, sticky="ew")

        email = None
        row = 4
        if not is_login:
            email = self.make_entry(card, "Email")
            email.grid(row=row, column=0, padx=34, pady=8, sticky="ew")
            row += 1

        password = self.make_entry(card, "Master password", show="•")
        password.grid(row=row, column=0, padx=34, pady=8, sticky="ew")
        row += 1

        confirm = None
        strength_label = None
        if not is_login:
            confirm = self.make_entry(card, "Confirm master password", show="•")
            confirm.grid(row=row, column=0, padx=34, pady=8, sticky="ew")
            row += 1
            strength_label = ctk.CTkLabel(card, text="Use 12+ chars with upper, lower, number, and symbol.", text_color=LUX_MUTED)
            strength_label.grid(row=row, column=0, padx=34, pady=(0, 10), sticky="w")
            row += 1

            def update_strength(*_args) -> None:
                score, suggestions = password_strength(password.get())
                label = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score]
                strength_label.configure(text=f"Strength: {label}" if score == 5 else "Strength: " + label + " - " + " ".join(suggestions[:2]))

            password.bind("<KeyRelease>", update_strength)

        def submit() -> None:
            try:
                if is_login:
                    self.session = self.service.authenticate_user(username.get(), password.get())
                    logging.info("User logged in: %s", self.session.username)

                    if not self.service.account_has_recovery_key(self.session.username):
                        recovery_key = self.service.rotate_recovery_key(self.session)
                        self.show_recovery_key_dialog(
                            recovery_key,
                            "Recovery key created",
                            "This account did not have a recovery key yet. Save this key now so you can reset your master password later.",
                        )

                    self.show_vault_screen()
                else:
                    if password.get() != confirm.get():
                        raise ValidationError("Passwords do not match.")
                    recovery_key = self.service.register_user(username.get(), email.get(), password.get())
                    self.show_recovery_key_dialog(
                        recovery_key,
                        "Account created",
                        "Save this recovery key now. It is the only way to reset your master password if you forget it.",
                    )
                    self.auth_mode.set("Login")
                    self.render_auth_form(card)
            except (PasswordManagerError, ValidationError, AuthenticationError) as exc:
                messagebox.showerror("Action failed", str(exc))
            except Exception as exc:
                self.show_error("Unexpected error", exc)

        password.bind("<Return>", lambda _event: submit())
        submit_text = "Unlock vault" if is_login else "Create secure vault"
        self.make_button(card, submit_text, submit).grid(row=row, column=0, padx=34, pady=(14, 10), sticky="ew")
        row += 1

        if is_login:
            self.make_button(
                card,
                "Forgot master password?",
                self.open_recovery_reset_dialog,
                fg_color="transparent",
                hover_color=LUX_SURFACE_3,
                text_color=LUX_GOLD,
                border_width=0,
            ).grid(row=row, column=0, padx=34, pady=(0, 8), sticky="ew")
            row += 1

        hint = "New here? Switch to Register above." if is_login else "Already registered? Switch to Login above."
        ctk.CTkLabel(
            card,
            text=hint,
            text_color=LUX_MUTED,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        ).grid(row=row, column=0, padx=34, pady=(6, 26))

    def show_recovery_key_dialog(self, recovery_key: str, title: str = "Recovery key", message: str = "Save this key somewhere safe.") -> None:
        dialog = ctk.CTkToplevel(self)
        dialog.title(title)
        dialog.geometry("620x360")
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(fg_color=LUX_BG)

        frame = ctk.CTkFrame(dialog, corner_radius=26, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER)
        frame.pack(fill="both", expand=True, padx=24, pady=24)
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            frame,
            text=title,
            text_color=LUX_TEXT,
            font=ctk.CTkFont(family="Georgia", size=28, weight="bold"),
        ).grid(row=0, column=0, padx=24, pady=(24, 6), sticky="w")
        ctk.CTkLabel(
            frame,
            text=message + "\n\nAurum Vault cannot recover your vault without your master password or this recovery key.",
            wraplength=520,
            justify="left",
            text_color=LUX_MUTED,
            font=ctk.CTkFont(family="Segoe UI", size=13),
        ).grid(row=1, column=0, padx=24, pady=(0, 14), sticky="w")

        key_box = self.make_entry(frame, "Recovery key", font=ctk.CTkFont(family="Courier", size=14, weight="bold"))
        key_box.grid(row=2, column=0, padx=24, pady=10, sticky="ew")
        key_box.insert(0, recovery_key)

        actions = ctk.CTkFrame(frame, fg_color="transparent")
        actions.grid(row=3, column=0, padx=24, pady=(16, 24), sticky="ew")
        actions.grid_columnconfigure((0, 1), weight=1)

        def copy_key() -> None:
            self.clipboard_clear()
            self.clipboard_append(recovery_key)
            messagebox.showinfo("Copied", "Recovery key copied. Store it somewhere safe.")

        self.make_button(actions, "Copy recovery key", copy_key).grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.make_button(actions, "I saved it", dialog.destroy, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=0, column=1, padx=(6, 0), sticky="ew")

    def open_recovery_reset_dialog(self) -> None:
        dialog = ctk.CTkToplevel(self)
        dialog.title("Reset master password")
        dialog.geometry("600x640")
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(fg_color=LUX_BG)

        frame = ctk.CTkFrame(dialog, corner_radius=26, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        frame.pack(fill="both", expand=True, padx=24, pady=24)
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(frame, text="Reset master password", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=26, weight="bold")).grid(row=0, column=0, padx=24, pady=(24, 6), sticky="w")
        ctk.CTkLabel(
            frame,
            text="Enter the username and the recovery key that was shown when the account was created. If the account was created before recovery-key support, log in once with the current master password and the app will create one.",
            wraplength=480,
            justify="left",
            text_color=LUX_MUTED,
        ).grid(row=1, column=0, padx=24, pady=(0, 18), sticky="w")

        username = self.make_entry(frame, "Username")
        username.grid(row=2, column=0, padx=24, pady=8, sticky="ew")
        recovery_key = self.make_entry(frame, "Recovery key")
        recovery_key.grid(row=3, column=0, padx=24, pady=8, sticky="ew")
        new_password = self.make_entry(frame, "New master password", show="•")
        new_password.grid(row=4, column=0, padx=24, pady=8, sticky="ew")
        confirm = self.make_entry(frame, "Confirm new master password", show="•")
        confirm.grid(row=5, column=0, padx=24, pady=8, sticky="ew")

        strength = ctk.CTkLabel(frame, text="Use 12+ chars with upper, lower, number, and symbol.", text_color=LUX_MUTED)
        strength.grid(row=6, column=0, padx=24, pady=(0, 8), sticky="w")

        def update_strength(*_args) -> None:
            score, suggestions = password_strength(new_password.get())
            label = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score]
            strength.configure(text=f"Strength: {label}" if score == 5 else "Strength: " + label + " - " + " ".join(suggestions[:2]))

        new_password.bind("<KeyRelease>", update_strength)

        def reset() -> None:
            try:
                if new_password.get() != confirm.get():
                    raise ValidationError("New passwords do not match.")
                self.session = self.service.reset_master_password_with_recovery(username.get(), recovery_key.get(), new_password.get())
                dialog.destroy()
                messagebox.showinfo("Password reset", "Your master password was reset. Your vault is unlocked.")
                self.show_vault_screen()
            except Exception as exc:
                self.show_error("Reset failed", exc)

        def explain_missing_key() -> None:
            messagebox.showinfo(
                "Recovery key required",
                "Aurum Vault cannot reset a master password without a saved recovery key.\n\n"
                "If you can still log in, open the vault and click Recovery key to create a new one.\n\n"
                "If you already forgot the master password and never saved a recovery key, the encrypted vault cannot be decrypted. "
                "This prevents anyone else from bypassing your vault security."
            )

        self.make_button(frame, "Reset and unlock vault", reset).grid(row=7, column=0, padx=24, pady=(18, 8), sticky="ew")
        self.make_button(
            frame,
            "I do not have a recovery key",
            explain_missing_key,
            fg_color="transparent",
            hover_color=LUX_SURFACE_3,
            text_color=LUX_GOLD,
            border_width=0,
        ).grid(row=8, column=0, padx=24, pady=(0, 8), sticky="ew")
        self.make_button(frame, "Cancel", dialog.destroy, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=9, column=0, padx=24, pady=(0, 24), sticky="ew")

    def create_new_recovery_key(self) -> None:
        if not self.session:
            return
        if not messagebox.askyesno("Create new recovery key", "This will invalidate your old recovery key. Continue?"):
            return
        try:
            recovery_key = self.service.rotate_recovery_key(self.session)
            self.show_recovery_key_dialog(
                recovery_key,
                "New recovery key",
                "Your old recovery key no longer works. Save this new one now.",
            )
        except Exception as exc:
            self.show_error("Could not create recovery key", exc)

    # ---------- vault screen ----------
    def show_vault_screen(self) -> None:
        if not self.session:
            self.show_auth_screen()
            return
        self.clear_window()

        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=286, corner_radius=0, fg_color=("#EFE3C8", "#090806"))
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(sidebar, text="◆", text_color=LUX_GOLD, font=ctk.CTkFont(size=42, weight="bold")).grid(row=0, column=0, padx=24, pady=(28, 8), sticky="w")
        ctk.CTkLabel(sidebar, text="Aurum Vault", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=24, weight="bold")).grid(row=1, column=0, padx=24, sticky="w")
        ctk.CTkLabel(
            sidebar,
            text=f"Signed in as {self.session.username}",
            text_color=LUX_MUTED,
        ).grid(row=2, column=0, padx=24, pady=(4, 24), sticky="w")

        self.stat_total = self.make_stat_card(sidebar, "Total entries", "0")
        self.stat_total.grid(row=3, column=0, padx=18, pady=6, sticky="ew")
        self.stat_weak = self.make_stat_card(sidebar, "Weak passwords", "0")
        self.stat_weak.grid(row=4, column=0, padx=18, pady=6, sticky="ew")
        self.stat_backups = self.make_stat_card(sidebar, "Backups", "0")
        self.stat_backups.grid(row=5, column=0, padx=18, pady=6, sticky="ew")

        self.make_button(sidebar, "+ New entry", self.open_entry_dialog).grid(row=6, column=0, padx=18, pady=(26, 8), sticky="ew")
        self.make_button(sidebar, "Generate password", self.open_generator_dialog, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=7, column=0, padx=18, pady=8, sticky="ew")
        self.make_button(sidebar, "Change master password", self.open_change_password_dialog, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=8, column=0, padx=18, pady=8, sticky="ew")
        self.make_button(sidebar, "Recovery key", self.create_new_recovery_key, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=9, column=0, padx=18, pady=8, sticky="ew")

        sidebar.grid_rowconfigure(10, weight=1)
        ctk.CTkLabel(
            sidebar,
            text="Data is stored locally in an encrypted vault.",
            wraplength=210,
            justify="left",
            text_color=LUX_MUTED,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        ).grid(row=11, column=0, padx=24, pady=12, sticky="w")
        self.make_button(sidebar, "Logout", self.logout, fg_color=LUX_DANGER, hover_color=LUX_DANGER_HOVER, text_color=("#FFFFFF", "#FFFFFF")).grid(
            row=12, column=0, padx=18, pady=(8, 24), sticky="ew"
        )

        content = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=30, pady=28)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(content, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="Password vault", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=34, weight="bold")).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            header,
            text="Search, copy, edit, and manage credentials.",
            text_color=LUX_MUTED,
            font=ctk.CTkFont(size=14),
        ).grid(row=1, column=0, pady=(3, 0), sticky="w")

        theme_switch = ctk.CTkSwitch(header, text="Light mode", command=self.toggle_theme)
        theme_switch.grid(row=0, column=1, rowspan=2, padx=8, sticky="e")

        toolbar = ctk.CTkFrame(content, corner_radius=22, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        toolbar.grid(row=1, column=0, sticky="ew", pady=(24, 16))
        toolbar.grid_columnconfigure(0, weight=1)

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_args: self.refresh_entries())
        search = self.make_entry(toolbar, "Search by website, username, URL, or notes...", textvariable=self.search_var)
        search.grid(row=0, column=0, padx=14, pady=14, sticky="ew")
        self.make_button(toolbar, "Clear", lambda: self.search_var.set(""), width=90, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=0, column=1, padx=(0, 14), pady=14)

        self.entries_frame = ctk.CTkScrollableFrame(content, corner_radius=24, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        self.entries_frame.grid(row=2, column=0, sticky="nsew")
        self.entries_frame.grid_columnconfigure(0, weight=1)
        self.refresh_entries()

    def make_stat_card(self, parent: ctk.CTkBaseClass, label: str, value: str) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, corner_radius=20, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text=label, text_color=LUX_MUTED, font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold")).grid(row=0, column=0, padx=16, pady=(12, 0), sticky="w")
        value_label = ctk.CTkLabel(frame, text=value, text_color=LUX_GOLD, font=ctk.CTkFont(family="Georgia", size=28, weight="bold"))
        value_label.grid(row=1, column=0, padx=16, pady=(0, 12), sticky="w")
        frame.value_label = value_label  # type: ignore[attr-defined]
        return frame

    def update_stats(self) -> None:
        if not self.session:
            return
        stats = self.service.stats(self.session)
        self.stat_total.value_label.configure(text=str(stats["total"]))  # type: ignore[attr-defined]
        self.stat_weak.value_label.configure(text=str(stats["weak"]))  # type: ignore[attr-defined]
        self.stat_backups.value_label.configure(text=str(stats["backups"]))  # type: ignore[attr-defined]

    def refresh_entries(self) -> None:
        if not self.session:
            return
        try:
            self.update_stats()
            for child in self.entries_frame.winfo_children():
                child.destroy()
            self.active_entries = self.service.search_entries(self.session, self.search_var.get())
            if not self.active_entries:
                self.render_empty_state()
                return
            for index, entry in enumerate(self.active_entries):
                self.render_entry_card(entry, index)
        except Exception as exc:
            self.show_error("Could not load entries", exc)

    def render_empty_state(self) -> None:
        box = ctk.CTkFrame(self.entries_frame, fg_color="transparent")
        box.grid(row=0, column=0, padx=24, pady=60, sticky="ew")
        ctk.CTkLabel(box, text="No passwords found", font=ctk.CTkFont(size=22, weight="bold")).pack(pady=(0, 8))
        ctk.CTkLabel(
            box,
            text="Create your first vault entry or adjust the search filter.",
            text_color=LUX_MUTED,
        ).pack(pady=(0, 18))
        self.make_button(box, "+ Add entry", self.open_entry_dialog, width=160).pack()

    def render_entry_card(self, entry: Dict[str, Any], row: int) -> None:
        card = ctk.CTkFrame(self.entries_frame, corner_radius=22, fg_color=LUX_SURFACE_2, border_width=1, border_color=LUX_BORDER_SOFT)
        card.grid(row=row, column=0, padx=14, pady=(14 if row == 0 else 8, 8), sticky="ew")
        card.grid_columnconfigure(1, weight=1)

        title = entry.get("title", "Untitled")
        username = entry.get("username", "") or "No username"
        url = entry.get("url", "") or "No URL"
        score, _ = password_strength(entry.get("password", ""))
        strength_text = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score]

        avatar = ctk.CTkFrame(card, width=54, height=54, corner_radius=18, fg_color=("#F0D99B", "#3A2C16"), border_width=1, border_color=LUX_BORDER)
        avatar.grid(row=0, column=0, rowspan=2, padx=16, pady=16)
        avatar.grid_propagate(False)
        ctk.CTkLabel(avatar, text=title[:1].upper(), text_color=LUX_GOLD, font=ctk.CTkFont(family="Georgia", size=24, weight="bold")).place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(card, text=title, text_color=LUX_TEXT, font=ctk.CTkFont(family="Segoe UI", size=16, weight="bold")).grid(row=0, column=1, sticky="sw", pady=(14, 0))
        ctk.CTkLabel(
            card,
            text=f"{username}  •  {url}  •  Strength: {strength_text}",
            text_color=LUX_MUTED,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        ).grid(row=1, column=1, sticky="nw", pady=(2, 14))

        entry_id = entry["id"]
        copy_btn = self.make_button(card, "Copy", lambda e=entry: self.copy_password(e), width=72)
        copy_btn.grid(row=0, column=2, rowspan=2, padx=(4, 4), pady=16)
        show_label = "Hide" if entry_id in self.visible_passwords else "Show"
        self.make_button(card, show_label, lambda e=entry: self.toggle_password_visibility(e), width=72, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=0, column=3, rowspan=2, padx=4, pady=16)
        self.make_button(card, "Edit", lambda e=entry: self.open_entry_dialog(e), width=72, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=0, column=4, rowspan=2, padx=4, pady=16)
        self.make_button(card, "Delete", lambda e=entry: self.delete_entry(e), width=78, fg_color=LUX_DANGER, hover_color=LUX_DANGER_HOVER, text_color=("#FFFFFF", "#FFFFFF")).grid(row=0, column=5, rowspan=2, padx=(4, 16), pady=16)

        if entry_id in self.visible_passwords:
            ctk.CTkLabel(
                card,
                text=entry.get("password", ""),
                font=ctk.CTkFont(family="Courier", size=13),
                text_color=("#0F172A", "#E5E7EB"),
            ).grid(row=2, column=1, columnspan=5, padx=(0, 16), pady=(0, 14), sticky="ew")

    def copy_password(self, entry: Dict[str, Any]) -> None:
        password = entry.get("password", "")
        self.clipboard_clear()
        self.clipboard_append(password)
        self.after(30_000, lambda value=password: self.clear_clipboard_if_same(value))
        messagebox.showinfo("Copied", "Password copied to clipboard. It will be cleared in 30 seconds if unchanged.")

    def clear_clipboard_if_same(self, value: str) -> None:
        try:
            if self.clipboard_get() == value:
                self.clipboard_clear()
        except tk.TclError:
            pass

    def toggle_password_visibility(self, entry: Dict[str, Any]) -> None:
        entry_id = entry["id"]
        if entry_id in self.visible_passwords:
            self.visible_passwords.remove(entry_id)
        else:
            self.visible_passwords.add(entry_id)
            self.after(15_000, lambda eid=entry_id: self.auto_hide_password(eid))
        self.refresh_entries()

    def auto_hide_password(self, entry_id: str) -> None:
        if entry_id in self.visible_passwords:
            self.visible_passwords.remove(entry_id)
            self.refresh_entries()

    def delete_entry(self, entry: Dict[str, Any]) -> None:
        if not self.session:
            return
        if not messagebox.askyesno("Delete entry", f"Delete '{entry.get('title', 'this entry')}'? This cannot be undone."):
            return
        try:
            self.service.delete_entry(self.session, entry["id"])
            self.refresh_entries()
        except Exception as exc:
            self.show_error("Delete failed", exc)

    # ---------- dialogs ----------
    def open_entry_dialog(self, entry: Optional[Dict[str, Any]] = None) -> None:
        if not self.session:
            return
        dialog = ctk.CTkToplevel(self)
        dialog.title("Edit entry" if entry else "New entry")
        dialog.geometry("520x620")
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(fg_color=LUX_BG)
        dialog.grid_columnconfigure(0, weight=1)

        form = ctk.CTkFrame(dialog, corner_radius=24, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        form.grid(row=0, column=0, padx=24, pady=24, sticky="nsew")
        form.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(form, text="Edit password" if entry else "Add password", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=26, weight="bold")).grid(row=0, column=0, padx=24, pady=(24, 4), sticky="w")
        ctk.CTkLabel(form, text="Keep the details clear so search works well.", text_color=("#64748B", "#94A3B8")).grid(row=1, column=0, padx=24, pady=(0, 18), sticky="w")

        title_entry = self.make_entry(form, "Title / Website")
        title_entry.grid(row=2, column=0, padx=24, pady=8, sticky="ew")
        user_entry = self.make_entry(form, "Username or email")
        user_entry.grid(row=3, column=0, padx=24, pady=8, sticky="ew")
        url_entry = self.make_entry(form, "URL")
        url_entry.grid(row=4, column=0, padx=24, pady=8, sticky="ew")

        password_row = ctk.CTkFrame(form, fg_color="transparent")
        password_row.grid(row=5, column=0, padx=24, pady=8, sticky="ew")
        password_row.grid_columnconfigure(0, weight=1)
        password_entry = self.make_entry(password_row, "Password", show="•")
        password_entry.grid(row=0, column=0, sticky="ew")
        self.make_button(password_row, "Generate", lambda: self.fill_generated_password(password_entry), width=100).grid(row=0, column=1, padx=(8, 0))

        strength_label = ctk.CTkLabel(form, text="Strength: -", text_color=("#64748B", "#94A3B8"))
        strength_label.grid(row=6, column=0, padx=24, pady=(0, 6), sticky="w")
        notes = ctk.CTkTextbox(form, height=120, corner_radius=16, fg_color=("#FFF8EA", "#0D0B08"), border_width=1, border_color=LUX_BORDER_SOFT, text_color=LUX_TEXT)
        notes.grid(row=7, column=0, padx=24, pady=8, sticky="ew")
        notes.insert("1.0", "Notes")

        if entry:
            title_entry.insert(0, entry.get("title", ""))
            user_entry.insert(0, entry.get("username", ""))
            url_entry.insert(0, entry.get("url", ""))
            password_entry.insert(0, entry.get("password", ""))
            notes.delete("1.0", tk.END)
            notes.insert("1.0", entry.get("notes", ""))

        def update_strength(*_args) -> None:
            score, suggestions = password_strength(password_entry.get())
            label = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score]
            strength_label.configure(text=f"Strength: {label}" if score >= 4 else f"Strength: {label} - {' '.join(suggestions[:2])}")

        password_entry.bind("<KeyRelease>", update_strength)
        update_strength()

        actions = ctk.CTkFrame(form, fg_color="transparent")
        actions.grid(row=8, column=0, padx=24, pady=(18, 24), sticky="ew")
        actions.grid_columnconfigure((0, 1), weight=1)

        def save() -> None:
            try:
                self.service.save_entry(
                    self.session,
                    title=title_entry.get(),
                    username=user_entry.get(),
                    password=password_entry.get(),
                    url=url_entry.get(),
                    notes=notes.get("1.0", tk.END).strip(),
                    entry_id=entry.get("id") if entry else None,
                )
                dialog.destroy()
                self.refresh_entries()
            except Exception as exc:
                self.show_error("Save failed", exc)

        self.make_button(actions, "Cancel", dialog.destroy, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.make_button(actions, "Save entry", save).grid(row=0, column=1, padx=(6, 0), sticky="ew")
        title_entry.focus_set()

    def fill_generated_password(self, password_entry: ctk.CTkEntry) -> None:
        password_entry.delete(0, tk.END)
        password_entry.insert(0, generate_password(20))

    def open_generator_dialog(self) -> None:
        dialog = ctk.CTkToplevel(self)
        dialog.title("Password generator")
        dialog.geometry("500x260")
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(fg_color=LUX_BG)

        frame = ctk.CTkFrame(dialog, corner_radius=24, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        frame.pack(fill="both", expand=True, padx=24, pady=24)
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text="Generate a strong password", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=24, weight="bold")).grid(row=0, column=0, columnspan=2, padx=20, pady=(20, 12), sticky="w")
        output = self.make_entry(frame, "Generated password", font=ctk.CTkFont(family="Courier", size=13))
        output.grid(row=1, column=0, columnspan=2, padx=20, pady=10, sticky="ew")

        def refresh() -> None:
            output.delete(0, tk.END)
            output.insert(0, generate_password(20))

        def copy() -> None:
            self.clipboard_clear()
            self.clipboard_append(output.get())
            messagebox.showinfo("Copied", "Generated password copied to clipboard.")

        self.make_button(frame, "Regenerate", refresh, fg_color=LUX_SECONDARY, hover_color=LUX_SECONDARY_HOVER, text_color=LUX_TEXT).grid(row=2, column=0, padx=(20, 6), pady=18, sticky="ew")
        self.make_button(frame, "Copy", copy).grid(row=2, column=1, padx=(6, 20), pady=18, sticky="ew")
        refresh()

    def open_change_password_dialog(self) -> None:
        if not self.session:
            return
        dialog = ctk.CTkToplevel(self)
        dialog.title("Change master password")
        dialog.geometry("500x390")
        dialog.transient(self)
        dialog.grab_set()
        dialog.configure(fg_color=LUX_BG)

        frame = ctk.CTkFrame(dialog, corner_radius=24, fg_color=LUX_SURFACE, border_width=1, border_color=LUX_BORDER_SOFT)
        frame.pack(fill="both", expand=True, padx=24, pady=24)
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text="Change master password", text_color=LUX_TEXT, font=ctk.CTkFont(family="Georgia", size=24, weight="bold")).grid(row=0, column=0, padx=20, pady=(20, 8), sticky="w")
        ctk.CTkLabel(frame, text="This re-encrypts your vault with the new password.", text_color=("#64748B", "#94A3B8")).grid(row=1, column=0, padx=20, pady=(0, 16), sticky="w")

        current = self.make_entry(frame, "Current master password", show="•")
        current.grid(row=2, column=0, padx=20, pady=8, sticky="ew")
        new = self.make_entry(frame, "New master password", show="•")
        new.grid(row=3, column=0, padx=20, pady=8, sticky="ew")
        confirm = self.make_entry(frame, "Confirm new master password", show="•")
        confirm.grid(row=4, column=0, padx=20, pady=8, sticky="ew")

        def save() -> None:
            try:
                if new.get() != confirm.get():
                    raise ValidationError("New passwords do not match.")
                self.session = self.service.change_master_password(self.session, current.get(), new.get())
                dialog.destroy()
                messagebox.showinfo("Updated", "Master password changed successfully.")
            except Exception as exc:
                self.show_error("Could not change password", exc)

        self.make_button(frame, "Update master password", save).grid(row=5, column=0, padx=20, pady=(18, 20), sticky="ew")

    # ---------- misc actions ----------
    def toggle_theme(self) -> None:
        current = ctk.get_appearance_mode()
        ctk.set_appearance_mode("light" if current.lower() == "dark" else "dark")

    def logout(self) -> None:
        self.session = None
        self.visible_passwords.clear()
        self.show_auth_screen()


def main() -> None:
    app = PasswordManagerApp()
    app.mainloop()


if __name__ == "__main__":
    main()

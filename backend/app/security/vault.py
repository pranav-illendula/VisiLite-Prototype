from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Optional

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_VAULT_FILE = Path(__file__).resolve().with_name("vault.json")
VAULT_FILE = str(DEFAULT_VAULT_FILE)
_VERIFIER_PLAINTEXT = b"VISILITE_VAULT_VERIFIED"
_VERIFIER_AAD = b"visilite-vault-verifier-v2"


class VaultLockedError(Exception):
    pass


class VaultItemNotFoundError(Exception):
    pass


def _atomic_write_json(target_path: Path, data: dict) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(target_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


class PersonalVault:
    def __init__(self, vault_file: Optional[str | Path] = None) -> None:
        self._lock = threading.RLock()
        self._key: Optional[bytes] = None
        self._vault_file = Path(vault_file) if vault_file is not None else None

    @property
    def vault_file(self) -> Path:
        if self._vault_file is not None:
            return self._vault_file
        env_path = os.getenv("VISILITE_VAULT_FILE")
        if env_path:
            return Path(env_path)
        return Path(VAULT_FILE)

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        # Argon2id for key derivation (OWASP recommended)
        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Type.ID,
        )

    @staticmethod
    def _encrypt_with_key(key: bytes, plaintext: bytes, aad: Optional[bytes] = None) -> dict[str, str]:
        nonce = os.urandom(12)
        aesgcm = AESGCM(key)
        ct_and_tag = aesgcm.encrypt(nonce, plaintext, aad)
        ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
        return {
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "tag": base64.b64encode(tag).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }

    @staticmethod
    def _decrypt_with_key(key: bytes, item: dict, aad: Optional[bytes] = None) -> bytes:
        nonce = base64.b64decode(item["nonce"])
        tag = base64.b64decode(item["tag"])
        ciphertext = base64.b64decode(item["ciphertext"])
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext + tag, aad)

    def _load_data(self) -> dict:
        path = self.vault_file
        if not path.exists():
            raise VaultLockedError("Vault is not initialized.")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "salt" not in data:
            raise VaultLockedError("Vault file is malformed.")
        return data

    def is_initialized(self) -> bool:
        with self._lock:
            try:
                self._load_data()
                return True
            except Exception:
                return False

    def initialize(self, password: str, *, overwrite: bool = False) -> None:
        """Creates a new vault with an encrypted key verifier; refuses to overwrite unless overwrite=True."""
        if not isinstance(password, str) or not password:
            raise ValueError("Master password must be a non-empty string.")
        with self._lock:
            path = self.vault_file
            if path.exists() and not overwrite:
                raise FileExistsError(f"Vault already exists at {path}. Pass overwrite=True to replace it.")
            salt = os.urandom(16)
            key = self._derive_key(password, salt)
            verifier = self._encrypt_with_key(key, _VERIFIER_PLAINTEXT, aad=_VERIFIER_AAD)
            data = {
                "version": 2,
                "salt": base64.b64encode(salt).decode("utf-8"),
                "verifier": verifier,
                "items": {},
            }
            _atomic_write_json(path, data)
            self._key = key

    def unlock(self, password: str) -> bool:
        """Verifies master password cryptographically before unlocking."""
        with self._lock:
            # Fail closed: any unlock attempt clears prior unlocked state first.
            self._key = None
            if not isinstance(password, str) or not password:
                return False
            try:
                data = self._load_data()
                salt = base64.b64decode(data["salt"])
                candidate_key = self._derive_key(password, salt)

                if "verifier" in data:
                    plain = self._decrypt_with_key(candidate_key, data["verifier"], aad=_VERIFIER_AAD)
                    if plain != _VERIFIER_PLAINTEXT:
                        return False
                else:
                    # Legacy v1 vault compatibility: must verify against at least one stored item.
                    items = data.get("items", {})
                    if not items:
                        return False
                    first_item = next(iter(items.values()))
                    self._decrypt_with_key(candidate_key, first_item, aad=None)

                self._key = candidate_key
                return True
            except (VaultLockedError, InvalidTag, ValueError, KeyError, TypeError, OSError, json.JSONDecodeError):
                self._key = None
                return False

    def lock(self) -> None:
        with self._lock:
            self._key = None

    def is_locked(self) -> bool:
        with self._lock:
            return self._key is None

    def list_fields(self) -> list[str]:
        with self._lock:
            if self._key is None:
                raise VaultLockedError("Vault is locked")
            try:
                data = self._load_data()
            except VaultLockedError:
                self._key = None
                raise
            return sorted(data.get("items", {}).keys())

    def set(self, field_name: str, value: str) -> None:
        if not isinstance(field_name, str) or not field_name.strip():
            raise ValueError("Field name must be a non-empty string.")
        if not isinstance(value, str):
            raise ValueError("Field value must be a string.")
        with self._lock:
            if self._key is None:
                raise VaultLockedError("Vault is locked")
            try:
                data = self._load_data()
            except VaultLockedError:
                self._key = None
                raise
            items = data.setdefault("items", {})
            items[field_name] = self._encrypt_with_key(self._key, value.encode("utf-8"))
            _atomic_write_json(self.vault_file, data)

    def get(self, field_name: str) -> str:
        with self._lock:
            if self._key is None:
                raise VaultLockedError("Vault is locked")
            try:
                data = self._load_data()
            except VaultLockedError:
                self._key = None
                raise
            items = data.get("items", {})
            if field_name not in items:
                raise VaultItemNotFoundError(f"Item '{field_name}' not found in vault")
            try:
                plaintext = self._decrypt_with_key(self._key, items[field_name])
                return plaintext.decode("utf-8")
            except (InvalidTag, ValueError, KeyError, TypeError) as exc:
                self._key = None
                raise VaultLockedError("Decryption failed.") from exc


# Global singleton
vault = PersonalVault()

"""Non-destructive vault master-password rotation utility.

No hardcoded or default passwords are used. Passwords are read from interactive
prompts (via getpass) or explicit operator-supplied environment variables.
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.security.vault import PersonalVault, VaultLockedError  # noqa: E402


def rotate_vault_file(
    vault_path: Path,
    old_password: str,
    new_password: str,
    *,
    create_backup: bool = True,
) -> tuple[int, Path | None]:
    """Safely re-key all items in ``vault_path`` without destroying data on error.

    Returns ``(rotated_item_count, backup_path)``.
    """
    if not old_password:
        raise ValueError("Current master password must not be empty.")
    if not new_password:
        raise ValueError("New master password must not be empty.")
    if new_password == old_password:
        raise ValueError("New master password must differ from current password.")
    if not vault_path.exists():
        raise FileNotFoundError(f"Vault file not found: {vault_path}")

    source_vault = PersonalVault(vault_file=vault_path)
    if not source_vault.unlock(old_password):
        raise VaultLockedError("Failed to unlock existing vault with the provided current password.")

    try:
        fields = source_vault.list_fields()
        decrypted_items: dict[str, str] = {}
        for field in fields:
            decrypted_items[field] = source_vault.get(field)
    finally:
        source_vault.lock()

    backup_path: Path | None = None
    if create_backup:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = vault_path.with_name(f"{vault_path.name}.{stamp}.bak")
        shutil.copy2(vault_path, backup_path)
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass

    fd, tmp_name = tempfile.mkstemp(prefix=".rotate-", suffix=".json", dir=str(vault_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        rotated_vault = PersonalVault(vault_file=tmp_path)
        rotated_vault.initialize(new_password, overwrite=True)
        for field, value in decrypted_items.items():
            rotated_vault.set(field, value)
        rotated_vault.lock()

        # Verify the newly written vault can unlock and decrypt every item before replacing.
        verify_vault = PersonalVault(vault_file=tmp_path)
        if not verify_vault.unlock(new_password):
            raise RuntimeError("Verification unlock failed on rotated vault.")
        try:
            if verify_vault.list_fields() != sorted(decrypted_items.keys()):
                raise RuntimeError("Field mismatch after rotation.")
            for field, expected in decrypted_items.items():
                if verify_vault.get(field) != expected:
                    raise RuntimeError(f"Decryption verification failed for '{field}'.")
        finally:
            verify_vault.lock()

        os.replace(tmp_path, vault_path)
        try:
            os.chmod(vault_path, 0o600)
        except OSError:
            pass
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    finally:
        decrypted_items.clear()

    return len(fields), backup_path


def _read_passwords_from_prompt() -> tuple[str, str]:
    old_password = getpass.getpass("Current vault master password: ")
    new_password = getpass.getpass("New vault master password: ")
    confirm_password = getpass.getpass("Confirm new vault master password: ")
    if new_password != confirm_password:
        raise ValueError("New passwords do not match.")
    return old_password, new_password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safely rotate the VisiLite encrypted vault master password.")
    parser.add_argument(
        "--vault-file",
        type=Path,
        default=PersonalVault().vault_file,
        help="Path to the encrypted vault.json file.",
    )
    parser.add_argument(
        "--from-env",
        action="store_true",
        help="Read VAULT_OLD_PASSWORD and VAULT_NEW_PASSWORD from environment variables instead of prompting.",
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip writing a timestamped encrypted backup file before replacing the vault.",
    )
    args = parser.parse_args(argv)

    try:
        if args.from_env:
            old_password = os.getenv("VAULT_OLD_PASSWORD", "")
            new_password = os.getenv("VAULT_NEW_PASSWORD", "")
        else:
            old_password, new_password = _read_passwords_from_prompt()

        count, backup = rotate_vault_file(
            args.vault_file,
            old_password,
            new_password,
            create_backup=not args.no_backup,
        )
        print(f"Vault rotated successfully ({count} item(s) re-encrypted).")
        if backup is not None:
            print(f"Encrypted backup saved at: {backup}")
        return 0
    except Exception as exc:
        print(f"Rotation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

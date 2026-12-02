import getpass
import os
import sys

# Add backend to path so we can import app
sys.path.append(os.path.join(os.path.dirname(__file__), "backend"))

from app.security.vault import VaultItemNotFoundError, VaultLockedError, vault  # noqa: E402


def main() -> None:
    print("VisiLite Personal Vault Manager")
    print("1. Initialize New Vault")
    print("2. Add/Update Field")
    print("3. Read Field")
    print("4. List Field Names")

    choice = input("Select an option (1-4): ").strip()

    if choice == "1":
        overwrite = False
        if vault.vault_file.exists():
            confirm_overwrite = input(
                f"Vault already exists at {vault.vault_file}. Type 'OVERWRITE' to replace it: "
            ).strip()
            if confirm_overwrite != "OVERWRITE":
                print("Aborted: existing vault was not overwritten.")
                return
            overwrite = True
        password = getpass.getpass("Create Master Password: ")
        confirm = getpass.getpass("Confirm Master Password: ")
        if not password or password != confirm:
            print("Error: Password cannot be empty and confirmations must match.")
            return
        vault.initialize(password, overwrite=overwrite)
        vault.lock()
        print("Vault initialized successfully.")

    elif choice == "2":
        password = getpass.getpass("Enter Master Password: ")
        if not vault.unlock(password):
            print("Error: Failed to unlock vault (not initialized or incorrect password).")
            return
        try:
            field = input("Field Name (e.g. Full Name): ").strip()
            value = getpass.getpass(f"Value for {field}: ")
            vault.set(field, value)
            print(f"Secured '{field}' into vault.")
        finally:
            vault.lock()

    elif choice == "3":
        password = getpass.getpass("Enter Master Password: ")
        if not vault.unlock(password):
            print("Error: Failed to unlock vault (not initialized or incorrect password).")
            return
        try:
            field = input("Field Name to read: ").strip()
            val = vault.get(field)
            print(f"{field} = {val}")
        except (VaultLockedError, VaultItemNotFoundError) as exc:
            print(f"Error: {exc}")
        finally:
            vault.lock()

    elif choice == "4":
        password = getpass.getpass("Enter Master Password: ")
        if not vault.unlock(password):
            print("Error: Failed to unlock vault (not initialized or incorrect password).")
            return
        try:
            fields = vault.list_fields()
            print("Stored fields:", ", ".join(fields) if fields else "(none)")
        finally:
            vault.lock()

    else:
        print("Invalid choice.")


if __name__ == "__main__":
    main()

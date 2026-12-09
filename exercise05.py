import hashlib
import secrets
import hmac
import json
import os
import getpass
from pathlib import Path

PASSWORD_FILE = Path("password_record.json")
MANIFEST_FILE = Path("file_manifest.json")
PBKDF2_ITERATIONS = 600_000
SALT_LENGTH = 16
CHUNK_SIZE = 4096


def load_json(filename):
    """Load a JSON object. Return an empty object if the file does not exist."""
    try:
        with open(filename, "r", encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict):
            print("Warning: JSON file must contain an object.")
            return {}
        return data
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError:
        print("Warning: JSON file is invalid or corrupted.")
        return {}


def save_json(filename, data):
    """Save a dictionary as formatted JSON."""
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


def read_password(prompt):
    """Read a password without displaying it when the terminal supports getpass."""
    try:
        return getpass.getpass(prompt)
    except (EOFError, OSError):
        print("Hidden password input is unavailable; input may be visible.")
        return input(prompt)


def derive_password_hash(password, salt, iterations):
    """Derive a password hash with PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )


def calculate_file_hash(filepath):
    """Calculate SHA-256 in chunks instead of reading the whole file at once."""
    digest = hashlib.sha256()

    with open(filepath, "rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def register_password():
    password = read_password("Enter a test password: ")

    if not password:
        print("Password cannot be empty.")
        return

    salt = secrets.token_bytes(SALT_LENGTH)
    derived_hash = derive_password_hash(
        password, salt, PBKDF2_ITERATIONS
    )

    record = {
        "salt": salt.hex(),
        "hash": derived_hash.hex(),
        "iterations": PBKDF2_ITERATIONS
    }

    save_json(PASSWORD_FILE, record)
    print("Password registered successfully.")
    print("Only the salt, derived hash, and iteration count were saved.")


def verify_password():
    record = load_json(PASSWORD_FILE)

    if not record:
        print("No password record found. Register a password first.")
        return

    try:
        salt = bytes.fromhex(record["salt"])
        stored_hash = bytes.fromhex(record["hash"])
        iterations = int(record["iterations"])

        if iterations <= 0 or len(salt) != SALT_LENGTH:
            raise ValueError("Invalid salt or iteration count.")

        password = read_password("Enter the password to verify: ")
        candidate_hash = derive_password_hash(password, salt, iterations)

        if hmac.compare_digest(candidate_hash, stored_hash):
            print("Password is correct.")
        else:
            print("Incorrect password.")

    except (KeyError, TypeError, ValueError):
        print("Password record is missing required fields or is corrupted.")


def calculate_and_save_file_hash():
    filepath_text = input("Enter the test file path: ").strip()
    if not filepath_text:
        print("File path cannot be empty.")
        return

    filepath = Path(os.path.abspath(os.path.expanduser(filepath_text)))

    if not filepath.is_file():
        print("File not found. Check the path and try again.")
        return

    try:
        digest = calculate_file_hash(filepath)
        manifest = load_json(MANIFEST_FILE)

        manifest[str(filepath)] = {
            "filename": filepath.name,
            "sha256": digest
        }

        save_json(MANIFEST_FILE, manifest)
        print("File SHA-256 calculated and saved.")
        print("SHA-256:", digest)

    except OSError as error:
        print("File error:", error)


def verify_file_integrity():
    filepath_text = input("Enter the same test file path: ").strip()
    if not filepath_text:
        print("File path cannot be empty.")
        return

    filepath = Path(os.path.abspath(os.path.expanduser(filepath_text)))
    manifest = load_json(MANIFEST_FILE)
    saved_record = manifest.get(str(filepath))

    if not isinstance(saved_record, dict):
        print("No saved reference found for this file. Calculate its hash first.")
        return

    if not filepath.is_file():
        print("File not found. Integrity cannot be checked.")
        return

    try:
        current_hash = calculate_file_hash(filepath)
        saved_hash = saved_record.get("sha256")

        if not isinstance(saved_hash, str):
            print("The saved file reference is invalid.")
            return

        if hmac.compare_digest(current_hash, saved_hash):
            print("File integrity: UNCHANGED.")
        else:
            print("WARNING: File integrity check FAILED. The file was modified.")

    except OSError as error:
        print("File error:", error)


def avalanche_effect():
    message1 = input("Enter the first message: ")
    message2 = input("Enter the second message: ")

    if len(message1) != len(message2):
        print("The two messages must have the same number of characters.")
        return

    changed_characters = sum(
        char1 != char2 for char1, char2 in zip(message1, message2)
    )

    if changed_characters != 1:
        print("The messages must differ by exactly one character.")
        return

    digest1 = hashlib.sha256(message1.encode("utf-8")).digest()
    digest2 = hashlib.sha256(message2.encode("utf-8")).digest()

    different_bits = sum(
        (byte1 ^ byte2).bit_count()
        for byte1, byte2 in zip(digest1, digest2)
    )

    print("\nFirst message SHA-256:", digest1.hex())
    print("Second message SHA-256:", digest2.hex())
    print("Different output bits:", different_bits, "out of 256")


def main():
    while True:
        print("\n============================================")
        print(" SECURE PASSWORD AND FILE INTEGRITY MANAGER")
        print("============================================")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            register_password()
        elif choice == "2":
            verify_password()
        elif choice == "3":
            calculate_and_save_file_hash()
        elif choice == "4":
            verify_file_integrity()
        elif choice == "5":
            avalanche_effect()
        elif choice == "0":
            print("Application closed. Goodbye.")
            break
        else:
            print("Invalid menu choice. Select 0, 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    main()

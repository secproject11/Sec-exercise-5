# Exercise 05: Secure Password and File Integrity Manager

## Description
This menu-driven Python application demonstrates secure password storage and file-integrity checking. It also demonstrates the avalanche effect of SHA-256.

## Requirements
- Python 3
- Python standard-library modules only: `hashlib`, `secrets`, `hmac`, `json`, `os`, `getpass`, and `pathlib`
- No third-party packages are required.

## Run
Save `exercise05.py` and run:

```bash
python exercise05.py
```

On some systems, use `python3 exercise05.py`.

## Menu options
1. **Register a password:** generates a unique random 16-byte salt, derives a hash using PBKDF2-HMAC-SHA256 with 600,000 iterations, and saves only the salt, derived hash, and iteration count.
2. **Verify a password:** derives a new hash using the stored salt and iteration count, then compares it with the stored hash using `hmac.compare_digest()`.
3. **Calculate file hash:** calculates a file's SHA-256 digest in 4,096-byte chunks and saves its filename and reference digest in a JSON manifest.
4. **Verify file integrity:** recalculates the digest and compares it with the saved reference.
5. **Demonstrate avalanche effect:** asks for two equal-length messages differing by exactly one character, displays their SHA-256 digests, and counts differing output bits.
0. **Exit:** closes the application.

## Files created at runtime
- `password_record.json` — contains the random salt, derived password hash, and PBKDF2 iteration count. It never contains the original password.
- `file_manifest.json` — contains file paths, filenames, and SHA-256 reference digests.

These files are created automatically when the corresponding menu options are used. They are intentionally not included in this source-code package because they contain generated test records and local file references.

## Suggested test procedure
1. Select option 1 and register a fictional test password.
2. Select option 2 and enter the correct password; the program should report that it is correct.
3. Select option 2 again and enter a wrong password; the program should report that it is incorrect.
4. Create a small test file such as `sample.txt` containing `Test document`.
5. Select option 3 and enter the path to `sample.txt`.
6. Select option 4 and enter the same path without changing the file; it should report `UNCHANGED`.
7. Edit `sample.txt`, then select option 4 again; it should report that the integrity check failed.
8. Select option 5 and enter `HELLO` and `JELLO`; the program displays both digests and the number of different bits.
9. Try an invalid menu choice; the program should display an error message.

## Answers to the exercise questions

### 1. Why is a cryptographic hash function called a one-way function?
It is straightforward to calculate a hash from input data, but computationally infeasible to recover the original input from the hash alone.

### 2. Why is it not appropriate to store passwords in plaintext?
If an attacker accesses a database containing plaintext passwords, the passwords are immediately exposed. Storing a salted, deliberately expensive password-derived hash makes password theft less damaging.

### 3. What is the purpose of a salt? Why should each password have a different salt?
A salt is random data combined with a password before deriving its stored hash. A unique salt ensures that identical passwords produce different stored values and prevents attackers from reusing precomputed hash tables across accounts.

### 4. Why do we use PBKDF2 instead of a single SHA-256 calculation for passwords?
A single SHA-256 calculation is very fast, allowing attackers to test many guesses quickly. PBKDF2 repeats a password-based derivation many times, increasing the cost of each password guess.

### 5. What does the avalanche effect demonstrate?
It demonstrates that a small change in the input, such as changing one character, produces a large and unpredictable change in the output hash. For SHA-256, about half of the 256 output bits are expected to differ on average.

### 6. How can the program detect that a file has been modified?
It calculates the file's current SHA-256 digest and compares it with the reference digest saved earlier. If the digests differ, the file has changed.

### 7. Would file integrity verification still be reliable if an attacker could modify both the file and the JSON manifest? Explain.
No. An attacker could modify the file and replace the saved digest in the JSON manifest with the digest of the modified file. The program could then report the file as unchanged. The manifest must be protected separately, for example with an HMAC key kept secret or a digital signature, and stored in a protected location.

## Security limitations
This is a classroom demonstration, not a complete production password-storage or file-integrity system. A local JSON manifest can be modified by someone with write access. The program should be used only with fictional test passwords and test files, never real account passwords or sensitive documents.

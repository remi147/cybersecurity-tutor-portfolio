"""
Password Strength Auditor & Hash Demo
======================================
Tutor: Remigiusz Ungeheuer
Topic: Authentication Security & Cryptographic Hashing

Learning Objectives:
  1. Understand password entropy and strength metrics
  2. Learn MD5 / SHA-1 vs bcrypt / argon2 (why weak hashes are dangerous)
  3. Demonstrate dictionary-attack simulation (education only)
"""

import hashlib
import re
import math
import string

# ---------------------------------------------------------------------------
# SECTION 1: Password Strength Checker
# ---------------------------------------------------------------------------

def calculate_entropy(password: str) -> float:
    """
    Shannon entropy: H = L * log2(pool_size)
    A good password has > 60 bits of entropy.
    """
    pool = 0
    if re.search(r'[a-z]', password): pool += 26
    if re.search(r'[A-Z]', password): pool += 26
    if re.search(r'[0-9]', password): pool += 10
    if re.search(r'[^a-zA-Z0-9]', password): pool += 32
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def check_strength(password: str) -> dict:
    """Return a detailed strength report for a password."""
    issues = []
    score = 0

    checks = [
        (len(password) >= 12,         "At least 12 characters",         2),
        (bool(re.search(r'[A-Z]', password)), "Uppercase letter",        1),
        (bool(re.search(r'[a-z]', password)), "Lowercase letter",        1),
        (bool(re.search(r'[0-9]', password)), "Digit",                   1),
        (bool(re.search(r'[^a-zA-Z0-9]', password)), "Special character",2),
        (not re.search(r'(.)\1{2,}', password), "No repeated chars (aaa)",1),
    ]

    for passed, label, pts in checks:
        if passed:
            score += pts
        else:
            issues.append(f"✗  Missing: {label}")

    entropy = calculate_entropy(password)
    rating = "Weak" if score < 4 else "Moderate" if score < 7 else "Strong"

    return {
        "password": "*" * len(password),
        "score": f"{score}/8",
        "rating": rating,
        "entropy_bits": round(entropy, 1),
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# SECTION 2: Hashing Demonstration
# ---------------------------------------------------------------------------

def hash_password(password: str) -> dict:
    """Show MD5, SHA-1, SHA-256 digests (educational — use bcrypt in production)."""
    encoded = password.encode()
    return {
        "md5    (BROKEN — never use)": hashlib.md5(encoded).hexdigest(),
        "sha1   (WEAK  — avoid)    ": hashlib.sha1(encoded).hexdigest(),
        "sha256 (OK for HMAC)      ": hashlib.sha256(encoded).hexdigest(),
        "sha512 (Better)           ": hashlib.sha512(encoded).hexdigest(),
    }


# ---------------------------------------------------------------------------
# SECTION 3: Simple Dictionary Attack Demo
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = [
    "password", "123456", "qwerty", "letmein",
    "admin", "welcome", "monkey", "dragon",
]

def dictionary_attack_demo(target_hash: str, algorithm: str = "sha256") -> str:
    """
    Simulates a simple dictionary attack.
    Shows WHY common passwords are always cracked first.
    """
    h = getattr(hashlib, algorithm)
    for word in COMMON_PASSWORDS:
        if h(word.encode()).hexdigest() == target_hash:
            return f"[!] CRACKED: '{word}' — this is why common passwords are dangerous!"
    return "[+] Not found in dictionary (good sign, but try a bigger wordlist)"


if __name__ == "__main__":
    test_passwords = ["password", "P@ssw0rd!", "T!ger$2026#Secure"]

    for pwd in test_passwords:
        print(f"\n{'─'*50}")
        report = check_strength(pwd)
        for k, v in report.items():
            print(f"  {k}: {v}")

    print("\n" + "─"*50)
    print("Hash comparison demo:")
    for algo, digest in hash_password("hunter2").items():
        print(f"  {algo}: {digest}")

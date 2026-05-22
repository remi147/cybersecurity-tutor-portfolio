"""
Cipher Toolkit — Encryption Teaching Demo
==========================================
Tutor: Remigiusz Ungeheuer
Topic: Cryptography Fundamentals

Learning Objectives:
  1. Understand classical vs modern ciphers
  2. See why Caesar/Vigenère are trivially broken
  3. Demonstrate symmetric (AES) and asymmetric (RSA) encryption

REQUIREMENTS: pip install cryptography
"""

import base64
import string

# ---------------------------------------------------------------------------
# Classical Ciphers (show why they're insecure)
# ---------------------------------------------------------------------------

def caesar_cipher(text: str, shift: int, decrypt: bool = False) -> str:
    """ROT-N Caesar cipher. Trivially broken by trying all 25 shifts."""
    if decrypt:
        shift = -shift
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return ''.join(result)


def brute_force_caesar(ciphertext: str) -> None:
    """Demonstrate why Caesar is insecure — try all 25 keys."""
    print("\nCaesar Brute-Force (all 25 shifts):")
    for shift in range(1, 26):
        attempt = caesar_cipher(ciphertext, shift, decrypt=True)
        print(f"  Shift {shift:>2}: {attempt}")


def vigenere_cipher(text: str, key: str, decrypt: bool = False) -> str:
    """Vigenère cipher. Broken by Kasiski examination / index of coincidence."""
    key = key.lower()
    result = []
    key_idx = 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[key_idx % len(key)]) - ord('a')
            if decrypt:
                shift = -shift
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
            key_idx += 1
        else:
            result.append(ch)
    return ''.join(result)


# ---------------------------------------------------------------------------
# Modern Symmetric Encryption (AES-256-GCM)
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    import os
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


def aes_encrypt(plaintext: str, password: str) -> dict:
    """Encrypt with AES-256-GCM using a password-derived key."""
    if not CRYPTO_AVAILABLE:
        return {"error": "pip install cryptography"}
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    key = kdf.derive(password.encode())
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return {
        "salt":       base64.b64encode(salt).decode(),
        "nonce":      base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }


def aes_decrypt(encrypted: dict, password: str) -> str:
    """Decrypt an AES-256-GCM encrypted payload."""
    if not CRYPTO_AVAILABLE:
        return "error: pip install cryptography"
    salt       = base64.b64decode(encrypted["salt"])
    nonce      = base64.b64decode(encrypted["nonce"])
    ciphertext = base64.b64decode(encrypted["ciphertext"])
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    key = kdf.derive(password.encode())
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode()


if __name__ == "__main__":
    # Classical ciphers
    msg = "ATTACK AT DAWN"
    enc = caesar_cipher(msg, 13)
    dec = caesar_cipher(enc, 13, decrypt=True)
    print(f"Caesar (shift 13): '{msg}' → '{enc}' → '{dec}'")

    brute_force_caesar(enc)

    vig_enc = vigenere_cipher("HELLO WORLD", "KEY")
    vig_dec = vigenere_cipher(vig_enc, "KEY", decrypt=True)
    print(f"\nVigenère: 'HELLO WORLD' → '{vig_enc}' → '{vig_dec}'")

    # AES-256-GCM
    if CRYPTO_AVAILABLE:
        secret = "Top secret message!"
        pwd    = "StrongPassword!99"
        blob   = aes_encrypt(secret, pwd)
        print(f"\nAES-256-GCM encrypted:\n  {blob}")
        recovered = aes_decrypt(blob, pwd)
        print(f"Decrypted: {recovered}")

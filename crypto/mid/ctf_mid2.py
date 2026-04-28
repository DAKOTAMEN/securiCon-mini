#!/usr/bin/env python3
"""
Challenge Generator for "CTR Mode Nonce Reuse Attack" (Mid Level 2)

Vulnerability: Using the SAME nonce for AES-CTR with different plaintexts
allows attackers to recover the keystream and decrypt secrets.

Attack: If keystream(nonce) is reused:
  - known_ciphertext XOR keystream = known_plaintext
  - secret_ciphertext XOR keystream = secret_plaintext
  
Therefore:
  - keystream = known_ciphertext XOR known_plaintext
  - secret_plaintext = secret_ciphertext XOR keystream

This demonstrates why nonce reuse in CTR mode is catastrophic for security.
"""

import base64
import json

from Crypto.Cipher import AES


def repeating_xor(data, key):
    """
    Encrypt/decrypt data using repeating XOR key.
    
    Args:
        data: bytes to XOR
        key: repeating key (cycles through if data longer than key)
    
    Returns:
        XORed bytes
    """
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


# Challenge setup: We have two plaintexts
flag = "Securinets{nonce_reuse_reveals_the_keystream}"
known_plaintext = b"LOG|2026-04-21|status=green|msg=backup-complete|user=svc-backup"
secret_plaintext = flag.encode("ascii")
known_flag_prefix = b"Securinets{"

# The secret is also XORed with a key before AES encryption
xor_key = b"ice"

# AES-CTR encryption parameters
key = bytes.fromhex(
    "00112233445566778899aabbccddeefffedcba98765432100123456789abcdef"
)
nonce = b"mid2ctr!"  # 8-byte nonce for AES-CTR

# Encryption process (the vulnerability):
# Step 1: XOR the secret with xor_key
masked_secret = repeating_xor(secret_plaintext, xor_key)

# Step 2: Encrypt both with AES-CTR using the SAME nonce (VULNERABLE!)
# When using the same nonce, AES-CTR generates the same keystream
# This allows an attacker with known_plaintext to compute the keystream
known_ciphertext = AES.new(key, AES.MODE_CTR, nonce=nonce).encrypt(known_plaintext)
secret_ciphertext = AES.new(key, AES.MODE_CTR, nonce=nonce).encrypt(masked_secret)

# Output the challenge data
print(json.dumps({
    "known_plaintext": known_plaintext.decode("ascii"),  # Hint for attacker
    "known_ciphertext_b64": base64.b64encode(known_ciphertext).decode("ascii"),
    "secret_ciphertext_b64": base64.b64encode(secret_ciphertext).decode("ascii"),
    "known_flag_prefix": known_flag_prefix.decode("ascii"),  # Hint for key recovery
}, indent=2))

#!/usr/bin/env python3
"""
Solver for "CTR Mode Nonce Reuse Attack" (Mid Level 2)

Vulnerability Exploited: AES-CTR with nonce reuse

The attack:
1. Attacker knows one plaintext-ciphertext pair (known_plaintext, known_ciphertext)
2. Both plaintexts were encrypted with the SAME nonce using AES-CTR
3. AES-CTR mode: ciphertext = plaintext XOR keystream(nonce)
4. Since keystream(nonce) is the same for both encryptions:
   - keystream = known_plaintext XOR known_ciphertext
   - secret_plaintext = secret_ciphertext XOR keystream

Steps:
1. Compute keystream by XORing known plaintext with known ciphertext
2. XOR keystream with secret ciphertext to unmask the XOR-encoded flag
3. Use known flag prefix to recover the inner repeating XOR key
4. XOR again to get the final flag
"""

import base64


# Challenge data
KNOWN_PLAINTEXT = "LOG|2026-04-21|status=green|msg=backup-complete|user=svc-backup"
KNOWN_CIPHERTEXT_B64 = "vnIa2dRIjOGEGvxvkK7QjIx7q2ADPbg96YmhFY6PPdFvr8QJgkPVIKXnkgGVFFXBLA5XHQEqUwYy5KX95eOb"
SECRET_CIPHERTEXT_B64 = "yDtbufd0udG4MNBJpJKq88QN0wNmDONYgPnPYezqbPsAwpts+ynuXtuK6mPo"
KNOWN_FLAG_PREFIX = b"Securinets{"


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


def recover_repeating_key(masked_data, known_prefix):
    """
    Recover the repeating XOR key using a known plaintext prefix.
    
    Since XOR is linear: plaintext XOR key = ciphertext
    Therefore: key = plaintext XOR ciphertext
    
    We know the first part of plaintext ("Securinets{"), so we can:
    1. XOR known_prefix with masked_data to extract the keystream
    2. Find the shortest repeating pattern that matches the keystream
    
    Args:
        masked_data: The XORed bytes (from CTR decryption)
        known_prefix: Known plaintext prefix bytes
    
    Returns:
        The repeating XOR key bytes
    
    Raises:
        ValueError: If key recovery fails
    """
    # Extract keystream by XORing known prefix with encrypted data
    keystream = bytes(
        masked_data[index] ^ known_prefix[index]
        for index in range(len(known_prefix))
    )

    # Find the shortest repeating pattern (the actual key)
    # Try key lengths from 1 to len(keystream)
    for key_len in range(1, len(keystream) + 1):
        candidate = keystream[:key_len]
        # Check if this candidate repeats to match the full keystream
        if all(keystream[i] == candidate[i % key_len] for i in range(len(keystream))):
            return candidate

    raise ValueError("failed to recover repeating XOR key")


def main():
    """
    Exploit AES-CTR nonce reuse to recover the secret plaintext.
    
    Attack flow:
    1. Decode base64 known plaintext and ciphertexts
    2. Recover keystream: keystream = known_plaintext XOR known_ciphertext
    3. Use keystream to decrypt secret: secret_encrypted = secret_ciphertext XOR keystream
    4. Now we have a double-encrypted flag: XOR(key) of flag bytes
    5. Use known prefix to recover the XOR key
    6. XOR with the key to get original flag
    """
    
    # Step 1: Prepare the known plaintext-ciphertext pair
    known_plaintext = KNOWN_PLAINTEXT.encode("ascii")
    known_ciphertext = base64.b64decode(KNOWN_CIPHERTEXT_B64)
    secret_ciphertext = base64.b64decode(SECRET_CIPHERTEXT_B64)

    # Step 2: Recover the AES-CTR keystream using known plaintext attack
    # keystream(nonce) = known_plaintext XOR known_ciphertext
    keystream = bytes(
        known_plaintext[index] ^ known_ciphertext[index]
        for index in range(len(known_plaintext))
    )
    
    # Step 3: Decrypt the secret ciphertext using the recovered keystream
    # secret_encrypted = secret_ciphertext XOR keystream
    # This reveals: secret_encrypted = XOR(flag, xor_key)
    masked_secret = bytes(
        secret_ciphertext[index] ^ keystream[index]
        for index in range(len(secret_ciphertext))
    )
    
    # Step 4: Recover the inner XOR key using known flag prefix
    xor_key = recover_repeating_key(masked_secret, KNOWN_FLAG_PREFIX)
    
    # Step 5: XOR the masked secret with the recovered key to get the flag
    plaintext = repeating_xor(masked_secret, xor_key).decode("ascii")

    # Output results
    print(f"[+] recovered xor key = {xor_key!r}")
    print(f"[+] plaintext = {plaintext}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Challenge Generator for "Multi-Layer Crypto" (Simple Level)

This script demonstrates a weak multi-layer encryption scheme:
1. XOR plaintext with a short repeating key
2. Split into 3-byte chunks
3. Encrypt each chunk with weak RSA (small modulus)

This is a CTF challenge generator, not a solver.
It creates the challenge parameters that solvers must crack.
"""

import base64
import json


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


def chunk_bytes(data, size):
    """
    Split data into fixed-size chunks.
    
    Args:
        data: bytes to split
        size: chunk size in bytes
    
    Yields:
        Chunk of specified size (last chunk may be smaller)
    """
    for start in range(0, len(data), size):
        yield data[start:start + size]


# Challenge parameters
flag = "Securinets{layered_crypto_is_weak}"
xor_key = b"K3y!"
chunk_size = 3  # Split plaintext into 3-byte chunks
cipher_block_size = 4  # Each RSA ciphertext block is 4 bytes

# RSA parameters (WEAK - small primes)
p = 40009
q = 40013
n = p * q  # n = 1600880117
e = 65537  # Standard RSA public exponent

# Encryption process (what we're giving to the attacker)
flag_bytes = flag.encode("ascii")

# Step 1: XOR the flag with repeating key
xored = repeating_xor(flag_bytes, xor_key)

# Step 2: Split into chunks and encrypt each with RSA
cipher_blocks = []
for block in chunk_bytes(xored, chunk_size):
    # Convert chunk to integer
    m_int = int.from_bytes(block, "big")
    # RSA encrypt: c = m^e mod n
    c_int = pow(m_int, e, n)
    cipher_blocks.append(c_int)

# Step 3: Convert ciphertext blocks to bytes
cipher_bytes = b"".join(block.to_bytes(cipher_block_size, "big") for block in cipher_blocks)

# Output the challenge data (this is what solvers receive)
print(json.dumps({
    "n": n,
    "e": e,
    "chunk_size": chunk_size,
    "message_len": len(flag_bytes),  # Provided as hint
    "ciphertext": base64.b64encode(cipher_bytes).decode("ascii"),
}, indent=2))

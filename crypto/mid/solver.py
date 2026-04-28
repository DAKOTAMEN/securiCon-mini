#!/usr/bin/env python3
"""
Solver for the "Multi-Layer Crypto" mini challenge.

Challenge: Decrypt a message that was:
1. XORed with a repeating key
2. Split into 3-byte chunks
3. Encrypted with weak RSA (small modulus)

Solution approach:
1. Factor the RSA modulus N into primes p and q
2. Calculate private exponent d using phi(N)
3. Decrypt each RSA block to recover XORed data
4. Use known flag prefix to recover the repeating XOR key
5. XOR the data again to get the original flag
"""

import base64
from math import isqrt


# RSA public parameters
N = 1600880117  # RSA modulus (product of two small primes)
E = 65537       # RSA public exponent

# Encryption parameters
CHUNK_SIZE = 3              # Each plaintext chunk is 3 bytes
CIPHER_BLOCK_SIZE = 4       # Each ciphertext block is 4 bytes
KNOWN_PREFIX = b"Securinets{"  # Known flag prefix for key recovery
CIPHERTEXT = "AaiIeTECBUgl+f32IHcwhxhXUYscVo9cFUXc01O+KToQxWxCAlihDQAoL4dMxExM"  # Base64-encoded ciphertext


def repeating_xor(data, key):
    """
    Perform repeating XOR encryption/decryption.
    
    XOR operation is symmetric: XOR(data, key) = XOR(XOR(data, key), key)
    So this function works for both encryption and decryption.
    
    Args:
        data: bytes to XOR
        key: repeating key (cycles through key if data is longer than key)
    
    Returns:
        XORed bytes
    """
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))



def factor(modulus):
    """
    Factor a number into its two prime factors.
    
    Since the RSA modulus is weak (product of small primes), we can brute force
    by testing all candidates up to sqrt(modulus).
    
    Args:
        modulus: Number to factor (N = p * q)
    
    Returns:
        Tuple of (p, q) where p * q = modulus
    
    Raises:
        ValueError: If factorization fails
    """
    limit = isqrt(modulus)
    for candidate in range(2, limit + 1):
        if modulus % candidate == 0:
            return candidate, modulus // candidate
    raise ValueError("failed to factor modulus")


def decrypt_blocks(ciphertext, d_value, modulus, message_len=None):
    """
    Decrypt RSA-encrypted blocks to recover XORed plaintext.
    
    Each 4-byte ciphertext block represents a 3-byte plaintext chunk.
    For each block:
      1. Convert 4 bytes to integer c
      2. Compute m = c^d mod N (RSA decryption)
      3. Convert m back to bytes
    
    Args:
        ciphertext: Base64-encoded RSA ciphertext
        d_value: RSA private exponent
        modulus: RSA modulus N
        message_len: (Optional) Known message length to trim padding
    
    Returns:
        XORed plaintext bytes
    """
    cipher_bytes = base64.b64decode(ciphertext)
    recovered = bytearray()

    # Process each 4-byte ciphertext block
    for offset in range(0, len(cipher_bytes), CIPHER_BLOCK_SIZE):
        block_bytes = cipher_bytes[offset:offset + CIPHER_BLOCK_SIZE]
        
        # Convert bytes to integer for RSA decryption
        c_value = int.from_bytes(block_bytes, "big")
        
        # Decrypt: m = c^d mod N
        m_value = pow(c_value, d_value, modulus)
        
        # Determine how many bytes this block should contribute
        block_len = CHUNK_SIZE
        if message_len and len(recovered) + CHUNK_SIZE > message_len:
            # If we know the message length, trim the last block to avoid padding
            block_len = message_len - len(recovered)
        
        # Convert decrypted integer back to bytes
        recovered.extend(m_value.to_bytes(block_len, "big"))

    return bytes(recovered)


def recover_repeating_key(xored_data, known_prefix):
    """
    Recover the repeating XOR key using a known plaintext prefix.
    
    Since XOR is linear: plaintext XOR key = ciphertext
    Therefore: key = plaintext XOR ciphertext
    
    We know the first 11 bytes of plaintext ("Securinets{"), so we can:
    1. XOR known_prefix with xored_data to extract the keystream
    2. Find the shortest repeating pattern that matches the keystream
    
    Args:
        xored_data: The XORed bytes (from RSA decryption)
        known_prefix: Known plaintext prefix bytes
    
    Returns:
        The repeating XOR key bytes
    
    Raises:
        ValueError: If key recovery fails
    """
    # Extract keystream by XORing known prefix with encrypted data
    keystream = bytes(
        xored_data[index] ^ known_prefix[index]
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
    Main solver: Decrypt the multi-layer encrypted flag.
    
    Steps:
    1. Factor RSA modulus into primes p and q
    2. Compute Euler's totient: phi(N) = (p-1)(q-1)
    3. Compute private exponent d: d ≡ e^-1 (mod phi(N))
    4. Decrypt RSA blocks to get XORed plaintext
    5. Recover repeating XOR key using known prefix
    6. XOR again to get original plaintext flag
    """
    
    # Step 1: Factor the RSA modulus
    # This is possible because N = p * q where p and q are small primes
    p_value, q_value = factor(N)
    
    # Step 2: Compute totient (Euler's phi function)
    # phi(N) = (p-1) * (q-1) is used to find the private key
    phi_value = (p_value - 1) * (q_value - 1)
    
    # Step 3: Compute RSA private exponent d
    # d ≡ e^-1 (mod phi(N))
    # Python 3.8+: pow(e, -1, phi) computes modular inverse
    d_value = pow(E, -1, phi_value)

    # Step 4: Decrypt RSA blocks to recover XORed data
    # Since we don't know the exact message length, we'll brute force it
    cipher_bytes = base64.b64decode(CIPHERTEXT)
    max_msg_len = (len(cipher_bytes) // CIPHER_BLOCK_SIZE) * CHUNK_SIZE
    
    best_flag = None
    xor_key = None
    
    # Try each possible message length until we find a valid flag
    for msg_len in range(len(KNOWN_PREFIX), max_msg_len + 1):
        try:
            # Decrypt with this message length
            xored_data = decrypt_blocks(CIPHERTEXT, d_value, N, msg_len)
            
            # Step 5: Recover the repeating XOR key
            # Use only the known prefix portion for key recovery
            xor_key = recover_repeating_key(xored_data[:len(KNOWN_PREFIX)], KNOWN_PREFIX)
            
            # Step 6: XOR the decrypted data with the key to get plaintext
            plaintext = repeating_xor(xored_data, xor_key).decode("ascii", errors="ignore")
            
            # Validate: Check if this is a valid flag (starts with prefix, ends with })
            if plaintext.startswith("Securinets{") and "}" in plaintext:
                flag_candidate = plaintext.split("}")[0] + "}"
                
                # Verify all characters are printable (no garbage)
                if all(c.isprintable() for c in flag_candidate):
                    best_flag = flag_candidate
                    break  # Found the valid flag!
        except (OverflowError, ValueError):
            # This message length didn't work, try the next one
            continue
    
    # Fallback if no valid flag found through brute force
    if not best_flag:
        xored_data = decrypt_blocks(CIPHERTEXT, d_value, N)
        xor_key = recover_repeating_key(xored_data, KNOWN_PREFIX)
        plaintext = repeating_xor(xored_data, xor_key).decode("ascii", errors="ignore")
        best_flag = plaintext.rstrip("\x00").rstrip()

    # Output results
    print(f"[+] p = {p_value}")
    print(f"[+] q = {q_value}")
    print(f"[+] d = {d_value}")
    if xor_key:
        print(f"[+] recovered xor key = {xor_key!r}")
    print(f"[+] flag = {best_flag}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
CTF CHALLENGE: Easy 1 - Single-Byte XOR
Demonstrates: brute forcing a one-byte XOR key with a known flag prefix
"""


def banner(title):
    print("+" + "=" * 78 + "+")
    print("|" + title.center(78) + "|")
    print("+" + "=" * 78 + "+")
    print()


def xor_with_byte(data, key):
    return bytes(value ^ key for value in data)


banner("CTF: EASY 1 - SINGLE-BYTE XOR")

flag = "Securinets{single_byte_xor_is_brittle}"
key = 0x37
ciphertext = xor_with_byte(flag.encode("ascii"), key).hex()

print("[!] Challenge Data:")
print(f"ciphertext_hex = {ciphertext}")
print("hint = flag format starts with Securinets{")
print()

banner("SOLVING THE CHALLENGE")

print("[STEP 1] Brute force all 256 one-byte keys")
print("-" * 80)

recovered_key = None
recovered_flag = None
cipher_bytes = bytes.fromhex(ciphertext)

for candidate in range(256):
    plaintext = xor_with_byte(cipher_bytes, candidate)
    try:
        decoded = plaintext.decode("ascii")
    except UnicodeDecodeError:
        continue

    if decoded.startswith("Securinets{") and decoded.endswith("}"):
        recovered_key = candidate
        recovered_flag = decoded
        break

if recovered_flag is None:
    print("[!] No valid flag found")
    raise SystemExit(1)

print(f"Recovered key: 0x{recovered_key:02x}")
print(f"Recovered flag: {recovered_flag}")
print()
banner(f"FLAG: {recovered_flag}")

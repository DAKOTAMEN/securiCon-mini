#!/usr/bin/env python3
"""
Solver for Easy 1 - Single-Byte XOR.
"""

CIPHERTEXT_HEX = "64525442455e595243444c445e59505b5268554e4352684f5845685e446855455e43435b524a"


def xor_with_byte(data, key):
    return bytes(value ^ key for value in data)


def main():
    cipher_bytes = bytes.fromhex(CIPHERTEXT_HEX)

    for candidate in range(256):
        plaintext = xor_with_byte(cipher_bytes, candidate)
        try:
            decoded = plaintext.decode("ascii")
        except UnicodeDecodeError:
            continue

        if decoded.startswith("Securinets{") and decoded.endswith("}"):
            print(f"[+] recovered key = 0x{candidate:02x}")
            print(f"[+] flag = {decoded}")
            return

    raise SystemExit("failed to recover the flag")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Solver for Easy 2 - Caesar Over Base64.
"""

import base64


CIPHERTEXT = "B2CqkEQwitC0j3aqFDCgFEQmi3Gsjs9pFEUsUqYmhEUmj3YwiNemk2Coh30="


def shift_letters(text, shift):
    result = []

    for ch in text:
        if "a" <= ch <= "z":
            result.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            result.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        else:
            result.append(ch)

    return "".join(result)


def main():
    for candidate in range(26):
        unshifted = shift_letters(CIPHERTEXT, -candidate)

        try:
            plaintext = base64.b64decode(unshifted, validate=True).decode("ascii")
        except Exception:
            continue

        if plaintext.startswith("Securinets{") and plaintext.endswith("}"):
            print(f"[+] recovered shift = {candidate}")
            print(f"[+] flag = {plaintext}")
            return

    raise SystemExit("failed to recover the flag")


if __name__ == "__main__":
    main()

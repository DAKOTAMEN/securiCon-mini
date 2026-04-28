#!/usr/bin/env python3
"""
CTF CHALLENGE: Easy 2 - Caesar Over Base64
Demonstrates: reversing a Caesar shift before base64 decoding
"""

import base64


def banner(title):
    print("+" + "=" * 78 + "+")
    print("|" + title.center(78) + "|")
    print("+" + "=" * 78 + "+")
    print()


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


banner("CTF: EASY 2 - CAESAR OVER BASE64")

flag = "Securinets{caesar_over_base64_is_still_weak}"
shift = 7
encoded_flag = base64.b64encode(flag.encode("ascii")).decode("ascii")
ciphertext = shift_letters(encoded_flag, shift)

print("[!] Challenge Data:")
print(f"ciphertext = {ciphertext}")
print("hint = the final plaintext is a base64 string before one extra transformation")
print()

banner("SOLVING THE CHALLENGE")

print("[STEP 1] Try all Caesar shifts")
print("-" * 80)

recovered_shift = None
recovered_flag = None

for candidate in range(26):
    unshifted = shift_letters(ciphertext, -candidate)

    try:
        plaintext = base64.b64decode(unshifted, validate=True).decode("ascii")
    except Exception:
        continue

    if plaintext.startswith("Securinets{") and plaintext.endswith("}"):
        recovered_shift = candidate
        recovered_flag = plaintext
        break

if recovered_flag is None:
    print("[!] No valid flag found")
    raise SystemExit(1)

print(f"Recovered shift: {recovered_shift}")
print(f"Recovered flag: {recovered_flag}")
print()
banner(f"FLAG: {recovered_flag}")

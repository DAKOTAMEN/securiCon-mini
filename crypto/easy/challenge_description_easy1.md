# Easy 1:  burn  Single-Byte XOR

## Summary

We intercepted a flag that was XORed with the same single byte over and over.

That is not real protection. Try all possible byte values and look for a valid flag.

## Provided Data

```text
text = 64525442455e595243444c445e59505b5268554e4352684f5845685e446855455e43435b524a
```

## Notes

- The flag format starts with `Securinets{`
- The ciphertext is hex-encoded
- The same one-byte key was used for every position

## Objective

Recover the original flag. 	
Securinets{single_byte_xor_is_brittle}

## Files

- `ctf_easy1.py`: challenge generator and author reference script
- `solver_easy1.py`: standalone solver for the published data
- `challenge_description_easy1.md`: this task description

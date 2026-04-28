# Easy 2:  Shifted   Caesar Over Base64

## Summary

A developer base64-encoded the flag and then applied a Caesar shift to the letters.

That still is not cryptography. Reverse the shift, decode the base64, and recover the flag.

## Provided Data

```text
text = B2CqkEQwitC0j3aqFDCgFEQmi3Gsjs9pFEUsUqYmhEUmj3YwiNemk2Coh30=
```

## Notes

- The final plaintext flag starts with `Securinets{`
- Only alphabetic characters were shifted
- Digits and base64 padding were left unchanged

## Objective

Recover the original flag.
Securinets{caesar_over_base64_is_still_weak}

## Files

- `ctf_easy2.py`: challenge generator and author reference script
- `solver_easy2.py`: standalone solver for the published data
- `challenge_description_easy2.md`: this task description

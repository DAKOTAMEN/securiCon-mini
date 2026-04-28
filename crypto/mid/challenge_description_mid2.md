# twin  Stream Cipher Reuse

Two ciphertexts were produced by the same AES-CTR key/nonce pair. One plaintext is known, and the secret was additionally masked with a short repeating XOR key.

## Provided Data

```text
known_ciphertext_b64 = "vnIa2dRIjOGEGvxvkK7QjIx7q2ADPbg96YmhFY6PPdFvr8QJgkPVIKXnkgGVFFXBLA5XHQEqUwYy5KX95eOb"
secret_ciphertext_b64 = "yDtbufd0udG4MNBJpJKq88QN0wNmDONYgPnPYezqbPsAwpts+ynuXtuK6mPo"
```

## Objective

Recover the original flag.

## How to Solve

1. Decode both ciphertexts from base64.
2. Recover the AES-CTR keystream by XORing the known plaintext with the known ciphertext.
3. XOR that keystream with the secret ciphertext to recover the masked secret.
4. The masked secret is still protected by a short repeating XOR key.
5. Use the known flag prefix `Securinets{` to recover the first bytes of that XOR key.
6. Find the shortest repeating pattern in those recovered bytes.
7. XOR the masked secret with that repeating key to recover the flag.

## Why This Works

AES-CTR is a stream cipher mode. If the same key and nonce are reused, the same keystream is reused.

That means:

- `known_ciphertext = known_plaintext XOR keystream`
- `secret_ciphertext = masked_secret XOR keystream`

So once the known plaintext is available, the keystream can be recovered directly and used to remove the CTR layer from the secret.

After that, only the short repeating XOR mask remains.

## Results

1. Recovered CTR keystream
   - first bytes:
   - `f23d5da5e678bed7a92ac842a29facff`

2. Recovered masked secret
   - hex:
   - `3a06061c110c0706111a180b060d060c3c170c16160c3c170c1500080f1636170d0c3c0e0c1a161d1100080e18`

3. Recovered repeating XOR key
   - `ice`

4. Final flag
   - `Securinets{nonce_reuse_reveals_the_keystream}`

# leak Multi-Layer Crypto

A message was XORed with a short repeating key, then each block was encrypted with weak RSA.

## Provided Data

```text
n = 1600880117
e = 65537
ciphertext = AaiIeTECBUgl+f32IHcwhxhXUYscVo9cFUXc01O+KToQxWxCAlihDQAoL4dMxExM
```

## Objective

Recover the original flag.

## How to Solve

1. Factor the RSA modulus `n` into its two prime factors.
2. Compute `phi(n) = (p - 1) * (q - 1)`.
3. Compute the private exponent `d` from `e` and `phi(n)`.
4. Decrypt each RSA block to recover the XORed plaintext.
5. Use the known flag prefix `Securinets{` to recover the repeating XOR key.
6. XOR the recovered data again with that key to get the flag.

## Results

1. RSA factorization
   - `p = 40009`
   - `q = 40013`

2. Private exponent
   - `phi(n) = 1600800096`
   - `d = 111186689`

3. RSA decryption output
   - XORed data (hex):
   - `18561a54395a17443f40024d2a4a1c532e572642394a0955246c105214441c40204e`

4. Recovered repeating XOR key
   - `K3y!`

5. Final flag
   - `Securinets{layered_crypto_is_weak}`

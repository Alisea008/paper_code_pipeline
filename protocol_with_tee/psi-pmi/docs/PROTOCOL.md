# Protocol

Session id `sid` (16 bytes), `n` data owners, `u` hash families, filter of `n_bits` bits.

1. TTP samples `σ ∈ [0, u)` and signs `("PSI-PMI/v1/TTP/sigma", sid, σ)`.
2. DO_i sends `g^r, c_1..c_{u-1}` to the TTP. For each family `h` it builds `Bloom_h(set_i)`
   and encrypts it with PASTA-3 under `k_sym^(i)`, nonce `H(sid, i, h)`.
3. TTP returns `pk_0` to DO_i and sends `T_i`, signed with `(sid, i)`, to S.
4. DO_i sends the `u` OT ciphertexts to S. Keystream and tag are bound to `sid || i`;
   the 128-bit tag also covers the ciphertext.
5. TEE sends DO_1 a quote over `(sid, TTP key, S1 key)`. After verifying it, DO_1 sends
   `sid, n_bits, H, D1', k_sym^(1)`. `D1'` uses `H("PSI-PMI/v2/D1/key", k_sym^(1))`.
6. S verifies `T_i`, recovers `m_σ^i`, transciphers it and computes `E_B = AND_i E_A^i`
   per group of `lanes` blocks.
7. S_1 signs `(sid, fingerprint(E_B))`.
8. TEE checks: unused sid; S_1 signature; σ registered; same sid in σ and host input;
   group count matches `n_bits`; decrypted slots are 0 or 1. It returns one token per element
   of `D1'` (zero if not a member), encrypted for DO_1. The sid is consumed only on success.

## Format changes compared with the previous version

PASTA nonce, `D1'` key, OT hashes and tag length, signed `T` message, TEE output.
Old and new components cannot be mixed.

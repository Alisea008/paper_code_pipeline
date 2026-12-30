# Threat model

## Assumptions
Semi-honest DOs. Semi-honest TTP that samples σ uniformly and does not collude with S or the TEE.

## What is simulated (no security guarantee today)
- **TEE.** An ordinary Rust struct in the same process as S.
- **Attestation.** `MockAttestation` signs with a key generated in RAM.
- **S / TEE key separation.** `PastaBfv` holds the secret key together with the evaluation
  keys. Whoever can transcipher can also decrypt every intermediate ciphertext.
- **Network.** In-process channels.

## TFHE backends
The client key is held only by the TEE backend; S works with the server key, so S cannot
decrypt (for shortint, Transieve's key struct also needs a client key: S gets a fresh,
unrelated one). The TEE and attestation remain simulated, and the TEE still receives every
`k_sym`.

## Who sees what, even with a real TEE
- The backend has no public-key encryption of the PASTA key: every DO's `k_sym` goes to the
  key holder (TEE). A party holding the TEE's inputs and a DO's OT output can read that DO's
  filter.
- The TEE sees `D1` in clear and the AND filter.
- S sees sizes and the number of elements of DO_1, and learns σ from the OT.

## What the checks do protect
- σ cannot be changed or replayed from another session.
- The filter size is set by DO_1, not by whoever calls `Eval`.
- PASTA keystreams differ across sessions, parties and families.
- Tampered OT ciphertexts are rejected. The TEE output hides elements and membership from S.

## Not protected
- The S_1 signature authenticates `E_B`; it does **not** prove that `E_B` was computed correctly.
- `used_sids` is in memory: a restart or rollback allows replay.
- Bloom lookups in the TEE access memory at element-dependent addresses (cache side channel).

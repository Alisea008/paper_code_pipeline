# Architecture

## Threads

| Thread | Work |
|--------|------|
| one per DO | Bloom + PASTA encryption (rayon over families and blocks), OT sender |
| TTP | σ, OT phase 2, signatures |
| caller (S + TEE) | FHE setup, receive loop, AND, TEE evaluation |
| rayon pool | per party: pack_key, OT phase 4, transcipher (over ciphertext groups); AND and decrypt per group |

FHE setup runs while the DOs encrypt and run the OT. Each party is transciphered as soon as
its key, `T` and OT ciphertexts have arrived and σ is known.

The receive loop uses `rayon::in_place_scope`, so it never blocks a pool worker that a DO
thread needs.

## Backends

`tee::Tee<B>` holds every protocol check; `B: TeeBackend` only fingerprints and decrypts.
`Tee1Pasta = Tee<PastaBackend>`. The TFHE path (`tfhe_psi`) collects all messages first and
then transciphers the parties in parallel; setup still overlaps with the data owners' work.

## Limits

- Channels are in-process `mpsc`: no serialisation, encryption or authentication.
- Splitting parties into processes needs serialisable and separable FHE keys, which the
  backend does not provide.
- Parallelism inside one PASTA evaluation (matrix-vector product) is inside Transieve.
- With overlapping phases, the timing columns do not add up to `total_s`. `sim_enc_s` is the
  slowest DO, `pack_key_s` the sum over parties, `transcipher_s` wall-clock time.

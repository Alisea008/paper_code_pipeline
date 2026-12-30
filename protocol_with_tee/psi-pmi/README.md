# PSI-PMI

A Rust implementation of a **Private Set Intersection with Pattern Matching / Multi-party Intersection (PSI-PMI)** protocol built on top of a **BFV + PASTA-3** homomorphic encryption backend (via [Transieve](https://github.com/)), combining:

- **Bloom filter** encoding of each party's set,
- **Oblivious Transfer (OT)** based on the Ristretto255 group to privately hand each data owner the correct ciphertext of the reference set,
- **PASTA-3 transciphering** from the symmetric (ChaCha20-Poly1305) domain into the FHE domain,
- a **Threshold AND** over all parties' ciphertexts,
- a **TEE (S_1)** that, after verification of signatures from the TTP and the S_1 signer, decrypts the final ciphertext and emits per-element authentication **tokens** for elements in the intersection.

The protocol is fully **multi-block**: the Bloom filter can be arbitrarily large (not constrained by `params.t`), and blocks are grouped so that each FHE ciphertext processes up to `lanes` PASTA blocks in a single AND evaluation.

---

## Table of contents

- [Architecture](#architecture)
- [Crates and modules](#crates-and-modules)
- [Protocol flow](#protocol-flow)
- [Usage](#usage)
  - [Running the end-to-end benchmark](#running-the-end-to-end-benchmark)
  - [CLI options](#cli-options)
  - [Multi-block sanity check](#multi-block-sanity-check)
- [Testing](#testing)
- [Security model](#security-model)
- [Communication cost](#communication-cost)
- [Security notices](#security-notices)
- [License](#license)

---

## Architecture

```
 DO_i thread ── g^r, c_j ──▶ TTP thread ── signed T_i, signed σ ──▶ S / TEE (caller thread)
 DO_i thread ◀── pk_0 ─────── TTP thread
 DO_i thread ── OT ciphertexts, k_sym^(i) ──────────────────────▶ S / TEE
 DO_1 thread ◀── attestation quote (MOCK) ──────────────────────── TEE
 DO_1 thread ── D1', H, k_sym^(1), n_bits ──────────────────────▶ TEE
 DO_1        ◀── encrypted tokens ──────────────────────────────── TEE
```

Parties are threads exchanging messages over in-process channels. **S and the TEE
share one thread and one `PastaBfv` context, which contains the BFV secret key:
their separation is simulated** (the backend exposes no public-key or
evaluation-only API). See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

More detail: [ARCHITECTURE](docs/ARCHITECTURE.md), [PROTOCOL](docs/PROTOCOL.md),
[NOTES](docs/NOTES.md).

---

## Ciphers and FHE backends

| `--cipher` | FHE backend | Notes | Test |
|------------|-------------|-------|------|
| `pasta` (default) | BFV (`fhe`) | PASTA-3, SIMD | run by default |
| `kreyvium` | TFHE boolean | | run by default |
| `grain128a` | TFHE boolean | | run by default |
| `aes128` | TFHE boolean | | `#[ignore]` |
| `rasta` | TFHE boolean | very slow: dense 525-bit linear layers | `#[ignore]` |
| `aes-shortint` | TFHE shortint | | `#[ignore]` |
| `rasta-shortint` | TFHE shortint | | `#[ignore]` |

```bash
cargo run --release --example bench_e2e -- --cipher kreyvium --n-bits 16 --hash-k 1 --runs 1
```

From code: `tfhe_psi::run_e2e_cipher(CipherSpec, force_degree, cfg, inputs)`.

TFHE backends use one ciphertext per filter bit, so cost grows linearly with `n * n_bits`
and large filters are not practical. `--degree` is ignored (CSV shows `-`). Parameters are
the `tfhe` 0.8 defaults used by Transieve.

Transieve's TFHE ciphers have a fixed IV/nonce, so the protocol derives a different key for
every (session, party, family) and encrypts the one for family σ inside the TEE.

A `n_bits` this small gives many Bloom false positives (`match=false` in the CSV is then expected).

---

## Crates and modules

| Module       | Responsibility                                                                                  |
|--------------|-------------------------------------------------------------------------------------------------|
| `bloom`      | `Family` / `HashFamilies`: SHAKE256-based positions; `BloomFilter` with bit packing and slot export |
| `ot`         | Ristretto255 1-out-of-`u` OT, context-bound, 128-bit tags over the ciphertext             |
| `pasta_fhe`  | `PastaFhe` trait + `TransievePasta` adapter; `ct_fingerprint(_multi)` for signing ciphertexts   |
| `sim`        | ChaCha20-Poly1305 SIM + PASTA-3-shaped multi-block keystream encryption (`pasta_sim::enc_blocks`) |
| `psi`        | End-to-end orchestration (`run_e2e_pasta`), multi-block pipeline, timings, comm cost            |
| `attest`     | `Attestation` trait and `MockAttestation` (no hardware guarantee)                               |
| `tfhe_psi`   | TFHE boolean / shortint backends and `run_e2e_cipher`                                           |
| `net`        | Messages exchanged between party threads                                                       |
| `sig`        | Ed25519 signer/verifier trait wrappers                                                          |
| `tee`        | `Tee1Pasta`: anti-replay by `sid`, host input gating, signature verification, decryption       |
| `ttp`        | Trusted Third Party: Ed25519 keys, domain-separated message builders (`sigma_msg`, `t_msg`, `eval_msg`) |
| `types`      | `Sid`, `Token`, freshness helpers                                                              |

---

## Protocol flow

See [docs/PROTOCOL.md](docs/PROTOCOL.md). The index is `σ ∈ [0, u)`.

---

## Usage

Add as a dependency (path or git):

```toml
[dependencies]
psi-pmi = { git = "https://github.com/<you>/psi-pmi" }
transieve = { git = "https://github.com/<you>/transieve" }
```

### Running the end-to-end benchmark

```bash
cargo run --release --example bench_e2e -- \
    --n 2 --u 4 --n-bits 128 --hash-k 3 \
    --set-size 10 --overlap 3 \
    --degree 8192 --runs 3 \
    --out bench_results.csv
```

A CSV is written with per-run timings (FHE setup, pack key, SIM enc, OT, transcipher, AND, TEE), ciphertext sizes, communication cost, and false positive / false negative counts.

### CLI options

| Flag          | Default               | Meaning                                                       |
|---------------|-----------------------|---------------------------------------------------------------|
| `--n`         | `2`                   | Number of data owners (≥ 2)                                   |
| `--u`         | `4`                   | Number of hash families / OT choices                          |
| `--n-bits`    | `128`                 | Bloom filter size in bits (multi-block if > `params.t`)       |
| `--hash-k`    | `3`                   | Hash functions per family                                     |
| `--degree`    | `8192`                | FHE degree (`0` = secure / 32768)                             |
| `--runs`      | `3`                   | Number of benchmark repetitions                               |
| `--set-size`  | `10`                  | Elements per DO                                               |
| `--overlap`   | `set_size / 3`        | Shared elements across all DOs                                |
| `--out`       | `bench_results.csv`   | CSV output path                                               |
| `--append`    | off                   | Append to existing CSV                                        |

Multi-block sizing for PASTA-3 (`t = 128`):

- `n_bits ≤ 128` → 1 block
- `degree 8192` → 16 lanes → up to **2048 bit** per ciphertext
- `degree 16384` → 32 lanes → up to **4096 bit**
- `degree 32768` → 64 lanes → up to **8192 bit**

Beyond that, additional ciphertexts are produced; RAM is the practical limit.

### Multi-block sanity check

```bash
cargo run --release --example multiblock_check
```

Verifies that for a set of `n_bits` values (including non-multiples of `t`) the transcipher + decrypt round-trip is exact.

---

## Testing

```bash
cargo test --release
```

- `protocol` — Bloom filter, OT (all paths, tampering, wrong context, malformed input), nonce separation.
- `tee_negative` — host input checks, σ signature bound to value and session, S_1 signature,
  group count, non-boolean slots, sid mismatch, replay, attestation binding.
- `e2e_pasta` — 2 and 3 parties with fixed sets.
- `e2e_matrix` — n, u, hash_k, n_bits (multi-block, multi-ciphertext), overlap, empty set,
  invalid parameters. The expected result is the plaintext Bloom filter of family σ.

Each FHE context needs about 3 GB of RAM at degree 8192, so heavy tests are serialised.
Two tests are `#[ignore]`d for memory reasons (5 parties; secure degree):

```bash
cargo test --release --test e2e_matrix -- --ignored
```

---

## Security model

Semi-honest data owners and TTP. **This is a research prototype: the TEE, the
attestation and the S/TEE key separation are simulated.** Full statement in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Communication cost

`n` parties, `u` families, `m = num_blocks * 1024` bytes. `total_bytes` sums:

| Path | Bytes | Times |
|------|-------|-------|
| DO → TTP | `(u-1)*32 + 32` | n |
| TTP → DO | `32` (`pk_0`) | n |
| TTP → S | `32 + 64` (`T`, signature) | n |
| TTP → TEE | `8 + 64` (σ, signature) | 1 |
| DO → S | `u * (m + 16)` | n |
| DO → TEE | `32` (`k_sym`) | n |
| TEE → S | packed PASTA key ciphertext | n |
| S → S_1 | `E_B` | 1 |
| S_1 → TEE | `E_B + 64` | 1 |
| DO_1 → TEE | `D1'` + key | 1 |
| TEE → DO_1 | encrypted tokens | 1 |

FHE evaluation and relinearisation keys are **not** counted (the backend does not expose them).

---

## Security notices

- `--degree 8192` (default, and used by the tests) is **insecure**: the modulus chain is
  about 700 bits, while 128-bit security at N=8192 allows 218. Benchmarks only.
- `--degree 0` selects a 128-bit-secure degree (32768). It supports at most **16 parties** and
  needs much more RAM.
- Bloom filters have false positives by design. With `n_bits = 128`, `k = 3` they are already
  frequent at 20 elements per party; size `n_bits` for the set size.
- The PASTA implementation in Transieve derives its matrices with `StdRng`, not with the XOF of
  the PASTA specification. It is not interoperable, and DO and server must use the same build.

---
The code currently depends on:

- [`curve25519-dalek`](https://crates.io/crates/curve25519-dalek) — Ristretto255
- [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) — signatures
- [`sha3`](https://crates.io/crates/sha3) — SHAKE256
- [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) — SIM encryption
- [`zeroize`](https://crates.io/crates/zeroize) — key wiping
- [`rayon`](https://crates.io/crates/rayon) — parallel block encryption
- [`transieve`](https://github.com/) — BFV + PASTA-3 backend (external)
- [`fhe`](https://crates.io/crates/fhe) — BFV primitives

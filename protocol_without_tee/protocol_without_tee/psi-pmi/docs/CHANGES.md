# Modifiche e ordine di applicazione

1. `Cargo.toml`: aggiunta `subtle = "2"` (cargo aggiorna il lockfile).
2. `src/sim.rs`, `src/psi.rs` — **nonce per sessione** (`derive_nonce`): prima il keystream si ripeteva tra run.
3. `src/ot.rs` — tag a 128 bit sul ciphertext, confronto constant-time, errori invece di panic, rifiuto del punto identità. Formato dei tag incompatibile con il precedente.
4. `src/pasta_fhe.rs`, `src/psi.rs` — controllo di sicurezza del grado (warning), zeroizzazione della chiave PASTA derivata.
5. `src/psi.rs` — `validate()`, duplicati di DO_1 rimossi (`do1_out` può essere più corto dell'input), indice fuori range = errore.
6. `src/psi.rs` — rayon su `pack_key`, SIM, OT fase 3-4, transcipher. Nessuno speedup misurato (macchina a 1 core).
7. `examples/bench_e2e_alt.rs` — exit code diverso da 0 se un run fallisce. `comm_total_bytes` cresce perché i tag sono di 16 byte invece di 6.
8. `tests/`, `src/cmux.rs`, `src/tee.rs`, `NOTES.md`, `README.md`, `docs/`, CI.

## Test eseguiti (release, 1 core, 3 GB circa, Transieve ridotto a `pasta.rs` + `circuit.rs`)
Passati: unit, `e2e_pasta` (5), `protocol` (2), `security` (5), `edge_cases` (3),
`matrix`: `four_parties`, `single_bit_filter`, `filter_sizes`, `grid_u1/2/4/8`.

Non completati per memoria (processo ucciso): `many_parties` a n=8 (anche il
codice originale muore a n=8 qui), `degree_16384`. Non eseguito: `sixteen_parties`.
La CI non è mai stata eseguita.

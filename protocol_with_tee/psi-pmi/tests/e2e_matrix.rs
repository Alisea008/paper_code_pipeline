//! Matrice di parametri (n, u, hash_k, n_bits, overlap, degree) ed edge case.
//! L'oracolo e' il Bloom filter in chiaro della famiglia sigma, quindi i falsi
//! positivi intrinseci del filtro non rendono i test casuali.

use psi_pmi::bloom::{BloomFilter, HashFamilies};
use psi_pmi::psi::{run_e2e_pasta, DataOwnerInput, E2eConfig};
use transieve::cipher::bfv::pasta::PASTA3;

// Ogni contesto FHE occupa ~3 GB: i test pesanti vanno eseguiti uno alla volta.
static HEAVY: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    HEAVY.lock().unwrap_or_else(|e| e.into_inner())
}

struct Case { n: usize, u: usize, k: usize, n_bits: usize, size: usize, overlap: usize }

fn cfg(u: usize, k: usize, n_bits: usize) -> E2eConfig {
    E2eConfig { u, n_bits, hash_k: k, seeds: (0..u).map(|i| [i as u8 + 1; 32]).collect() }
}

fn sets(n: usize, size: usize, overlap: usize) -> Vec<Vec<Vec<u8>>> {
    (0..n)
        .map(|a| {
            (0..size)
                .map(|i| {
                    if i < overlap { format!("common_{i}") } else { format!("private_{a}_{i}") }
                        .into_bytes()
                })
                .collect()
        })
        .collect()
}

fn inputs(s: &[Vec<Vec<u8>>]) -> Vec<DataOwnerInput> {
    s.iter()
        .enumerate()
        .map(|(a, e)| DataOwnerInput { elements: e.clone(), k_sym: vec![a as u8 + 7; 32] })
        .collect()
}

fn check(c: Case, degree: Option<usize>) {
    let s = sets(c.n, c.size, c.overlap);
    let cfg = cfg(c.u, c.k, c.n_bits);
    let res = run_e2e_pasta(PASTA3, degree, &cfg, inputs(&s)).expect("e2e");

    let hashes = HashFamilies::new(cfg.seeds.clone(), c.k);
    let family = hashes.get(res.sigma);
    let filters: Vec<BloomFilter> = s
        .iter()
        .map(|set| {
            let mut f = BloomFilter::new(c.n_bits);
            set.iter().for_each(|x| f.insert(x, family));
            f
        })
        .collect();
    let want: Vec<&Vec<u8>> =
        s[0].iter().filter(|x| filters.iter().all(|f| f.contains(x, family))).collect();
    assert_eq!(res.found_intersection.iter().collect::<Vec<_>>(), want);
    assert_eq!(res.false_negatives, 0);
    assert_eq!(res.do1_out.len(), c.size);
    assert_eq!(res.comm.num_blocks, c.n_bits.div_ceil(128));
}

#[test]
fn single_family_single_hash_no_overlap() {
    let _serial = serial();
    check(Case { n: 2, u: 1, k: 1, n_bits: 128, size: 4, overlap: 0 }, Some(8192));
}

#[test]
fn four_parties_full_overlap() {
    let _serial = serial();
    check(Case { n: 4, u: 2, k: 3, n_bits: 128, size: 3, overlap: 3 }, Some(8192));
}

#[test]
#[ignore = "sop_levels=3: serve piu' di 4 GB di RAM"]
fn five_parties_partial_overlap() {
    let _serial = serial();
    check(Case { n: 5, u: 3, k: 2, n_bits: 128, size: 4, overlap: 2 }, Some(8192));
}

#[test]
fn multiblock_not_multiple_of_8_or_t() {
    let _serial = serial();
    check(Case { n: 2, u: 4, k: 5, n_bits: 367, size: 12, overlap: 4 }, Some(8192));
}

#[test]
fn multi_group_more_blocks_than_lanes() {
    let _serial = serial();
    // 17 blocchi > 16 lane: due ciphertext.
    check(Case { n: 2, u: 2, k: 3, n_bits: 2176, size: 20, overlap: 7 }, Some(8192));
}

#[test]
fn empty_set() {
    let _serial = serial();
    check(Case { n: 2, u: 2, k: 3, n_bits: 128, size: 0, overlap: 0 }, Some(8192));
}

#[test]
#[ignore = "degree sicuro 32768: molta RAM (stima > 10 GB), eseguire con --ignored"]
fn secure_degree() {
    let _serial = serial();
    check(Case { n: 2, u: 4, k: 3, n_bits: 128, size: 6, overlap: 2 }, None);
}

#[test]
fn invalid_parameters_rejected_before_any_fhe_work() {
    let two = || inputs(&sets(2, 2, 1));
    let run = |c: E2eConfig, i| run_e2e_pasta(PASTA3, Some(8192), &c, i).is_err();
    assert!(run(cfg(2, 0, 128), two()), "hash_k=0");
    assert!(run(cfg(2, 3, 0), two()), "n_bits=0");
    assert!(run(cfg(0, 3, 128), two()), "u=0");
    assert!(run(E2eConfig { u: 3, ..cfg(2, 3, 128) }, two()), "u != seeds");
    assert!(run(cfg(2, 3, 128), inputs(&sets(1, 2, 1))), "n=1");
    let mut short = two();
    short[1].k_sym.truncate(16);
    assert!(run(cfg(2, 3, 128), short), "short key");
    // Errore nel setup FHE (nessun degree sicuro per n=17): tutti i thread
    // devono terminare, senza blocchi.
    let many = inputs(&sets(17, 1, 1));
    assert!(run_e2e_pasta(PASTA3, None, &cfg(2, 3, 128), many).is_err(), "n=17 secure");
}

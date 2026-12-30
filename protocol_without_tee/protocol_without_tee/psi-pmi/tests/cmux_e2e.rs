mod common;
use common::*;
use psi_pmi::bloom::Family;
use psi_pmi::psi::run_e2e_pasta_cmux;
use transieve::cipher::bfv::pasta::PASTA3;

// The homomorphic lookup must give what the plaintext Bloom filters predict
fn check_cmux(n: usize, n_bits: usize) {
    let c = cfg(2, n_bits, 3);
    let s = sets(n, 4, 2);
    let res = run_e2e_pasta_cmux(PASTA3, Some(8192), &c, owners(&s)).expect("run");
    let family = Family::new(c.seeds[res.sigma], c.hash_k);
    for (x, token) in &res.do1_out {
        let want = family.positions(x, n_bits).iter().all(|p| {
            s.iter().all(|set| set.iter().any(|y| family.positions(y, n_bits).contains(p)))
        });
        assert_eq!(*token != [0u8; 32], want, "n={n} n_bits={n_bits}");
    }
    assert_eq!(res.false_negatives, 0);
}

#[test]
fn two_parties_one_block() {
    check_cmux(2, 128);
}

#[test]
fn two_parties_two_blocks() {
    check_cmux(2, 200);
}

#[test]
fn three_parties() {
    check_cmux(3, 128);
}

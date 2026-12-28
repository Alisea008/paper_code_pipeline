mod common;
use common::*;

// n = 4 needs two multiplicative levels: the first case where depth matters
#[test]
fn four_parties() {
    check(&cfg(4, 129, 3), &sets(4, 6, 2));
}

#[test]
fn single_bit_filter() {
    check(&cfg(1, 1, 1), &sets(2, 3, 1));
}

// Slow: cargo test --release --test matrix -- --ignored --test-threads=1
#[test]
#[ignore]
fn many_parties() {
    for n in [3, 8] {
        check(&cfg(4, 128, 3), &sets(n, 6, 2));
    }
}

#[test]
#[ignore]
fn sixteen_parties() {
    check(&cfg(4, 128, 3), &sets(16, 6, 2));
}

#[test]
#[ignore]
fn filter_sizes() {
    for n_bits in [1, 7, 8, 9, 127, 129, 200, 255, 257, 500] {
        check(&cfg(2, n_bits, 2), &sets(2, 6, 2));
    }
}

// Every (u, hash_k) pair; overlap cycles through none, a third, all
fn grid(u: usize) {
    for k in 1..=4 {
        check(&cfg(u, 128, k), &sets(2, 6, [0, 2, 6][(u + k) % 3]));
    }
}

#[test]
#[ignore]
fn grid_u1() { grid(1) }
#[test]
#[ignore]
fn grid_u2() { grid(2) }
#[test]
#[ignore]
fn grid_u4() { grid(4) }
#[test]
#[ignore]
fn grid_u8() { grid(8) }

#[test]
#[ignore]
fn degree_16384() {
    let res = psi_pmi::psi::run_e2e_pasta_alt(
        transieve::cipher::bfv::pasta::PASTA3,
        Some(16384),
        &cfg(2, 128, 3),
        owners(&sets(2, 6, 2)),
    )
    .expect("run");
    assert_eq!(res.false_negatives, 0);
}

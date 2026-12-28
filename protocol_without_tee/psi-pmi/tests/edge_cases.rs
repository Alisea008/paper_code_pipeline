mod common;
use common::*;
use psi_pmi::psi::{run_e2e_pasta_alt, E2eConfig};
use psi_pmi::Error;
use transieve::cipher::bfv::pasta::PASTA3;

fn rejects(c: E2eConfig, n: usize) {
    let r = run_e2e_pasta_alt(PASTA3, Some(8192), &c, owners(&sets(n, 2, 1)));
    assert!(matches!(r, Err(Error::Invalid(_))));
}

#[test]
fn invalid_configurations_are_errors() {
    rejects(cfg(4, 128, 0), 2); // hash_k = 0 would accept every element
    rejects(cfg(4, 0, 3), 2);
    rejects(cfg(0, 128, 3), 2);
    rejects(cfg(4, 128, 3), 1);
    let mut mismatch = cfg(4, 128, 3);
    mismatch.u = 2;
    rejects(mismatch, 2);
    let mut short = owners(&sets(2, 2, 1));
    short[1].k_sym.truncate(4);
    let r = run_e2e_pasta_alt(PASTA3, Some(8192), &cfg(4, 128, 3), short);
    assert!(matches!(r, Err(Error::Invalid(_))));
}

#[test]
fn empty_sets() {
    check(&cfg(2, 64, 2), &[vec![], vec![]]);
}

#[test]
fn duplicates_empty_non_utf8_and_long_elements() {
    let long = vec![0xAB; 1 << 16];
    let a = vec![b"x".to_vec(), b"x".to_vec(), vec![], vec![0xff, 0x00, 0xfe], long.clone()];
    let b = vec![vec![], vec![0xff, 0x00, 0xfe], long];
    check(&cfg(2, 257, 3), &[a, b]);
}

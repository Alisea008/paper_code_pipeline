//! Shared helpers. The oracle predicts DO_1's output from plaintext Bloom
//! filters for the observed sigma, so tests stay exact even with false positives.
#![allow(dead_code)]

use std::collections::HashSet;

use psi_pmi::bloom::Family;
use psi_pmi::psi::{run_e2e_pasta_alt, DataOwnerInput, E2eConfig};
use transieve::cipher::bfv::pasta::PASTA3;

pub fn cfg(u: usize, n_bits: usize, hash_k: usize) -> E2eConfig {
    let seeds = (0..u).map(|i| [i as u8 + 1; 32]).collect();
    E2eConfig { u, n_bits, hash_k, seeds }
}

pub fn owners(sets: &[Vec<Vec<u8>>]) -> Vec<DataOwnerInput> {
    sets.iter()
        .enumerate()
        .map(|(i, s)| DataOwnerInput { elements: s.clone(), k_sym: vec![i as u8 + 7; 32] })
        .collect()
}

/// `n` sets of `size` elements sharing `overlap` of them.
pub fn sets(n: usize, size: usize, overlap: usize) -> Vec<Vec<Vec<u8>>> {
    (0..n)
        .map(|a| {
            (0..size)
                .map(|i| {
                    let owner = if i < overlap { "all".to_string() } else { a.to_string() };
                    format!("{owner}_{i}").into_bytes()
                })
                .collect()
        })
        .collect()
}

pub fn check(c: &E2eConfig, sets: &[Vec<Vec<u8>>]) {
    let res = run_e2e_pasta_alt(PASTA3, Some(8192), c, owners(sets)).expect("run");
    let family = Family::new(c.seeds[res.sigma], c.hash_k);
    let pos = |x: &[u8]| family.positions(x, c.n_bits);
    let filters: Vec<HashSet<usize>> =
        sets.iter().map(|s| s.iter().flat_map(|x| pos(x)).collect()).collect();
    let mut seen = HashSet::new();
    let want: Vec<(&[u8], bool)> = sets[0]
        .iter()
        .map(Vec::as_slice)
        .filter(|x| seen.insert(*x))
        .map(|x| (x, pos(x).iter().all(|p| filters.iter().all(|f| f.contains(p)))))
        .collect();
    let got: Vec<(&[u8], bool)> =
        res.do1_out.iter().map(|(x, t)| (x.as_slice(), *t != [0u8; 32])).collect();
    assert_eq!(got, want, "n={} u={} n_bits={} k={}", sets.len(), c.u, c.n_bits, c.hash_k);
    assert_eq!(res.false_negatives, 0);
}

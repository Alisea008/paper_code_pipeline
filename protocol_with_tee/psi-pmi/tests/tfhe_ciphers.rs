//! Un protocollo completo per ciascun cifrario TFHE, con filtri piccoli.
//! L'oracolo e' il Bloom filter in chiaro della famiglia sigma.

use psi_pmi::bloom::{BloomFilter, HashFamilies};
use psi_pmi::psi::{DataOwnerInput, E2eConfig};
use psi_pmi::tfhe_psi::run_e2e_cipher;
use transieve::cipher::CipherSpec;

static HEAVY: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn check(cipher: &str) {
    let _serial = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let sets: [[&[u8]; 3]; 2] = [[b"alice", b"bob", b"carol"], [b"bob", b"dave", b"erin"]];
    let inputs = sets
        .iter()
        .enumerate()
        .map(|(i, s)| DataOwnerInput {
            elements: s.iter().map(|x| x.to_vec()).collect(),
            k_sym: vec![i as u8 + 7; 32],
        })
        .collect();
    let cfg = E2eConfig { u: 2, n_bits: 16, hash_k: 1, seeds: vec![[1; 32], [2; 32]] };
    let spec = CipherSpec::parse(cipher).expect("cipher");
    let res = run_e2e_cipher(spec, None, &cfg, inputs).expect("e2e");

    let hashes = HashFamilies::new(cfg.seeds.clone(), cfg.hash_k);
    let family = hashes.get(res.sigma);
    let mut other = BloomFilter::new(cfg.n_bits);
    sets[1].iter().for_each(|x| other.insert(x, family));
    let want: Vec<Vec<u8>> = sets[0]
        .iter()
        .filter(|x| other.contains(x, family))
        .map(|x| x.to_vec())
        .collect();
    assert_eq!(res.found_intersection, want);
    assert_eq!(res.false_negatives, 0);
}

#[test]
fn kreyvium() { check("kreyvium"); }

#[test]
fn grain128a() { check("grain128a"); }

#[test]
#[ignore = "lento"]
fn aes128_boolean() { check("aes128"); }

#[test]
#[ignore = "lento"]
fn rasta_boolean() { check("rasta"); }

#[test]
#[ignore = "molto lento"]
fn aes128_shortint() { check("aes-shortint"); }

#[test]
#[ignore = "molto lento"]
fn rasta_shortint() { check("rasta-shortint"); }

#[test]
fn unimplemented_bfv_cipher_is_an_error() {
    let cfg = E2eConfig { u: 1, n_bits: 16, hash_k: 1, seeds: vec![[1; 32]] };
    let spec = CipherSpec::Bfv(transieve::cipher::CipherBfv::Dasta);
    assert!(run_e2e_cipher(spec, None, &cfg, vec![]).is_err());
}

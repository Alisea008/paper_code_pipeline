use psi_pmi::ot::*;
use psi_pmi::pasta_fhe::is_128_bit_secure;
use psi_pmi::sim::{derive_nonce, pasta_sim, NonceDomain};
use transieve::cipher::bfv::pasta::{P, PASTA3};

#[test]
fn every_sigma_recovers_and_tampering_is_detected() {
    let mut rng = rand::thread_rng();
    for u in [1, 2, 4, 8] {
        let msgs: Vec<Vec<u8>> = (0..u).map(|i| vec![i as u8; 64]).collect();
        for sigma in 0..u {
            let (state, p1) = ot_phase1(u, &mut rng);
            let out = ot_phase2_with_sigma(u, &p1, sigma, &mut rng).unwrap();
            let mut cts = ot_phase3(&state, &out.pk0_bytes, &msgs).unwrap();
            assert_eq!(ot_phase4(&out.t, &cts).unwrap(), (sigma, msgs[sigma].clone()));
            cts[sigma].ct[0] ^= 1;
            assert!(ot_phase4(&out.t, &cts).is_err());
        }
    }
}

#[test]
fn malformed_ot_input_is_an_error_not_a_panic() {
    let mut rng = rand::thread_rng();
    let (state, mut p1) = ot_phase1(4, &mut rng);
    assert!(ot_phase2_with_sigma(4, &p1, 4, &mut rng).is_err());
    assert!(ot_phase2(0, &p1, &mut rng).is_err());
    assert!(ot_phase3(&state, &[0u8; 32], &vec![vec![0]; 4]).is_err()); // identity
    assert!(ot_phase3(&state, &[1u8; 5], &[]).is_err());
    p1.c.pop();
    assert!(ot_phase2(4, &p1, &mut rng).is_err());
}

#[test]
fn new_session_means_new_keystream() {
    let key = [7u8; 32];
    let zeros = [0u8; 128];
    let enc = |sid| {
        let n = derive_nonce(&sid, NonceDomain::Filter, 0);
        pasta_sim::enc_blocks(&zeros, &key, n, PASTA3)
    };
    assert_ne!(enc([1u8; 16]), enc([2u8; 16]));
}

#[test]
fn single_block_encoders_agree_and_round_trip() {
    let key = [7u8; 32];
    let bits: Vec<u8> = (0..128).map(|i| (i % 3 == 0) as u8).collect();
    let a = pasta_sim::enc(&bits, &key, [5, 6], PASTA3);
    assert_eq!(a, pasta_sim::enc_blocks(&bits, &key, [5, 6], PASTA3)[0]);
    let k = psi_pmi::sim::derive_pasta_key(&key, PASTA3.t);
    let plain = transieve::cipher::bfv::pasta::decrypt(&k, &pasta_sim::bytes_to_words(&a), [5, 6], PASTA3);
    assert!(plain.iter().zip(&bits).all(|(&m, &b)| m % P == b as u64));
}

#[test]
fn security_bound() {
    assert!(!is_128_bit_secure(PASTA3, 8192, 1));
    assert!(!is_128_bit_secure(PASTA3, 16384, 1));
    assert!(is_128_bit_secure(PASTA3, 32768, 4));
    assert!(!is_128_bit_secure(PASTA3, 32768, 5)); // n > 16 has no secure degree
}

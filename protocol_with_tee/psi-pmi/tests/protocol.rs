use psi_pmi::bloom::{BloomFilter, Family};
use psi_pmi::ot::{ot_phase1, ot_phase2, ot_phase3, ot_phase4};

#[test]
fn bloom_no_false_negatives() {
    let seed = [7u8; 32];
    let f = Family::new(seed, 3);
    let mut bf = BloomFilter::new(8192);
    let items: Vec<Vec<u8>> = (0..200u32).map(|i| i.to_le_bytes().to_vec()).collect();
    for x in &items { bf.insert(x, &f); }
    for x in &items { assert!(bf.contains(x, &f)); }
}

#[test]
fn ot_all_sigmas() {
    let u = 4;
    let messages: Vec<Vec<u8>> = (0..u).map(|i| vec![i as u8; 64]).collect();
    for _ in 0..20 {
        let mut rng = rand::thread_rng();
        let (state, p1) = ot_phase1(u, &mut rng);
        let ttp_out = ot_phase2(u, &p1, &mut rng).unwrap();
        let cts = ot_phase3(&state, &ttp_out.pk0_bytes, &messages, b"ctx").unwrap();
        let (j, m) = ot_phase4(&ttp_out.t, &cts, b"ctx").unwrap();
        assert_eq!(j, ttp_out.sigma);
        assert_eq!(m, messages[ttp_out.sigma]);
    }
}

#[test]
fn ot_rejects_tampering_and_wrong_context() {
    let messages = vec![vec![5u8; 64]; 4];
    let mut rng = rand::thread_rng();
    let (state, p1) = ot_phase1(4, &mut rng);
    let ttp = ot_phase2(4, &p1, &mut rng).unwrap();
    let mut cts = ot_phase3(&state, &ttp.pk0_bytes, &messages, b"sid-A").unwrap();
    assert!(ot_phase4(&ttp.t, &cts, b"sid-B").is_err());
    cts[ttp.sigma].ct[0] ^= 1;
    assert!(ot_phase4(&ttp.t, &cts, b"sid-A").is_err());
}

#[test]
fn ot_rejects_malformed_input() {
    let mut rng = rand::thread_rng();
    let (state, mut p1) = ot_phase1(4, &mut rng);
    assert!(ot_phase3(&state, &[0u8; 32], &vec![vec![0u8; 8]; 4], b"c").is_err()); // identity
    p1.c.pop();
    assert!(ot_phase2(4, &p1, &mut rng).is_err());
}

#[test]
fn pasta_nonce_separates_sessions_parties_families() {
    use psi_pmi::sim::pasta_nonce;
    let base = pasta_nonce(&[1; 16], 0, 0);
    assert_ne!(base, pasta_nonce(&[2; 16], 0, 0));
    assert_ne!(base, pasta_nonce(&[1; 16], 1, 0));
    assert_ne!(base, pasta_nonce(&[1; 16], 0, 1));
}

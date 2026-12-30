mod common;
use common::*;
use psi_pmi::bloom::Family;
use psi_pmi::sim::NonceDomain;
use psi_pmi::tc::{message_key, run_alg2, run_alg2_pbs, BitBackend, Boolean, Clear, Shortint};
use transieve::cipher::{Cipher, CipherShortint, CipherSpec, ShortintKeys};

const CIPHERS: [&str; 5] = ["grain", "kreyvium", "aes", "aes-shortint", "rasta-shortint"];

// Protocol logic for every cipher, without FHE
#[test]
fn all_ciphers_match_plaintext_bloom() {
    for name in CIPHERS {
        let c = cfg(3, 200, 3);
        let s = sets(3, 6, 2);
        let fhe = Clear(CipherSpec::parse(name).expect(name));
        let res = run_alg2(&fhe, 0.0, &c, owners(&s)).expect(name);
        let f = Family::new(c.seeds[res.sigma], 3);
        for (x, token) in &res.do1_out {
            let want = f.positions(x, 200).iter().all(|p| {
                s.iter().all(|set| set.iter().any(|y| f.positions(y, 200).contains(p)))
            });
            assert_eq!(*token != [0u8; 32], want, "{name}");
        }
        assert_eq!(res.false_negatives, 0, "{name}");
    }
}

#[test]
fn message_keys_are_separated() {
    let k = |sid: u8, d, hu| message_key(&[7; 32], &[sid; 16], d, hu, 128);
    let base = k(1, NonceDomain::Filter, 0);
    assert_ne!(base, k(2, NonceDomain::Filter, 0));
    assert_ne!(base, k(1, NonceDomain::Index, 0));
    assert_ne!(base, k(1, NonceDomain::Filter, 1));
}

// Real FHE, several minutes: cargo test --release --test tc -- --ignored
#[test]
#[ignore]
fn grain_fhe_round_trip() {
    let fhe = Boolean { cipher: Cipher::Grain128a, keys: transieve::fhe::Keys::generate() };
    let key = message_key(&[7; 32], &[1; 16], NonceDomain::Filter, 0, 128);
    let plain = vec![true]; // the warm-up dominates, whatever the length
    let data = fhe.cipher().encrypt_stream(&key, &plain);
    let enc: Vec<_> = key.iter().map(|&b| fhe.encrypt(b)).collect();
    let (out, _) = fhe.transcipher(&enc, &data);
    let (bits, _, _) = fhe.and_decrypt(&[out.clone(), out]);
    assert_eq!(bits, plain);
}

// The MUX-tree path must agree with the simulated one (logic only, no FHE)
#[test]
fn pbs_path_matches_plaintext_bloom() {
    for n_bits in [1, 7, 128, 200] {
        let c = cfg(2, n_bits, 3);
        let s = sets(3, 5, 2);
        let fhe = Clear(CipherSpec::parse("grain").unwrap());
        let res = run_alg2_pbs(&fhe, 0.0, &c, owners(&s)).expect("run");
        let f = Family::new(c.seeds[res.sigma], 3);
        for (x, token) in &res.do1_out {
            let want = f.positions(x, n_bits).iter().all(|p| {
                s.iter().all(|set| set.iter().any(|y| f.positions(y, n_bits).contains(p)))
            });
            assert_eq!(*token != [0u8; 32], want, "n_bits={n_bits}");
        }
    }
}

// Real FHE: AND of two filters, then a MUX-tree lookup at every index
fn fhe_lookup<B: BitBackend>(fhe: &B) {
    use psi_pmi::cmux::{lookup, Cmux};
    struct G<'a, B>(&'a B);
    impl<B: BitBackend> Cmux for G<'_, B> {
        type Selector = B::Ct;
        type Value = B::Ct;
        fn cmux(&self, s: &B::Ct, a: &B::Ct, b: &B::Ct) -> B::Ct {
            self.0.mux(s, a, b)
        }
    }
    // Six entries, so the tree also has to pad
    let (x, y) = ([1, 1, 0, 1, 0, 1], [1, 0, 1, 1, 1, 1]);
    let table: Vec<B::Ct> = x
        .iter()
        .zip(y)
        .map(|(&a, b)| fhe.and(&fhe.encrypt(a == 1), &fhe.encrypt(b == 1)))
        .collect();
    for i in 0..8usize {
        let sel: Vec<B::Ct> = (0..3).map(|k| fhe.encrypt((i >> k) & 1 == 1)).collect();
        let got = fhe.decrypt(&lookup(&G(fhe), &table, &sel, fhe.zero()).unwrap());
        let want = i < 6 && x[i] == 1 && y[i] == 1;
        assert_eq!(got, want, "index {i}");
    }
}

#[test]
fn boolean_pbs_lookup() {
    fhe_lookup(&Boolean { cipher: Cipher::Grain128a, keys: transieve::fhe::Keys::generate() });
}

#[test]
fn shortint_pbs_lookup() {
    for cipher in [CipherShortint::Aes128, CipherShortint::Rasta] {
        let keys = ShortintKeys::generate(cipher.parameters());
        fhe_lookup(&Shortint { cipher, keys });
    }
}

//! Test negativi del TEE: replay, host input duplicato, firme non legate, ecc.

use psi_pmi::attest::{report_data, Attestation, MockAttestation};
use psi_pmi::bloom::HashFamilies;
use psi_pmi::pasta_fhe::{ct_fingerprint_multi, PastaFhe, TransievePasta};
use psi_pmi::sig::{Ed25519Signer, Ed25519Verifier, Signer};
use psi_pmi::sim::{d1_key, enc_with_nonce, pasta_sim};
use psi_pmi::tee::{open_tokens, Tee1Pasta, TeeHostInputPasta};
use psi_pmi::ttp::{eval_msg, sigma_msg, t_msg, Ttp};
use psi_pmi::types::{fresh_sid, Sid};

use fhe::bfv::Ciphertext;
use transieve::cipher::bfv::pasta::PASTA3;

// Ogni contesto FHE occupa ~3 GB: i test pesanti vanno eseguiti uno alla volta.
static HEAVY: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    HEAVY.lock().unwrap_or_else(|e| e.into_inner())
}

fn mk_tee() -> (Tee1Pasta, TransievePasta, Ttp, Ed25519Signer) {
    let fhe = TransievePasta { params: PASTA3, force_degree: Some(8192) };
    let ctx = fhe.setup(1).expect("setup");
    let ttp = Ttp::new();
    let s1 = Ed25519Signer::generate();
    let v = |k: Vec<u8>| Box::new(Ed25519Verifier::from_bytes(&k).unwrap());
    let tee = Tee1Pasta::new(
        ctx,
        fhe.clone(),
        v(ttp.signer.verifying_key_bytes()),
        v(s1.verifying_key_bytes()),
    );
    (tee, fhe, ttp, s1)
}

fn mk_host_input(sid: Sid) -> TeeHostInputPasta {
    let k_sym = vec![0u8; 32];
    TeeHostInputPasta {
        sid,
        n_bits: 128,
        d1_prime: vec![enc_with_nonce(&d1_key(&k_sym), b"x")],
        hashes: HashFamilies::new(vec![[0u8; 32]], 1),
        k_sym,
    }
}

/// E_B valido (bit 0/1) ottenuto col transcipher.
fn bits_ct(tee: &Tee1Pasta, fhe: &TransievePasta, bit: u8) -> Ciphertext {
    let k = [9u8; 32];
    let key_ct = fhe.pack_key(tee.ctx(), &k).unwrap();
    let block = pasta_sim::enc_blocks(&[bit; 128], &k, [1, 2], PASTA3);
    fhe.transcipher(tee.ctx(), &key_ct, [1, 2], &[0], &[pasta_sim::bytes_to_words(&block[0])])
        .unwrap()
}

fn sign_eval(s1: &Ed25519Signer, sid: &Sid, e_b: &[Ciphertext]) -> Vec<u8> {
    s1.sign(&eval_msg(sid, &ct_fingerprint_multi(e_b)))
}

fn register(tee: &mut Tee1Pasta, ttp: &Ttp, sid: &Sid, sigma: usize) {
    let sig = ttp.signer.sign(&sigma_msg(sid, sigma));
    tee.register_sigma(sid, sigma, &sig).unwrap();
}

fn assert_err<T>(r: psi_pmi::Result<T>, needle: &str) {
    let msg = match r {
        Ok(_) => panic!("expected error containing {needle:?}"),
        Err(e) => e.to_string(),
    };
    assert!(msg.contains(needle), "got {msg:?}, expected {needle:?}");
}

#[test]
fn host_input_double_rejected() {
    let _serial = serial();
    let (mut tee, ..) = mk_tee();
    tee.submit_host_input(mk_host_input(fresh_sid())).unwrap();
    assert_err(tee.submit_host_input(mk_host_input(fresh_sid())), "already submitted");
}

#[test]
fn host_input_invalid_rejected() {
    let _serial = serial();
    let (mut tee, ..) = mk_tee();
    let mut h = mk_host_input(fresh_sid());
    h.n_bits = 0;
    assert_err(tee.submit_host_input(h), "invalid host input");
    let mut h = mk_host_input(fresh_sid());
    h.hashes = HashFamilies::new(vec![[0u8; 32]], 0);
    assert_err(tee.submit_host_input(h), "invalid hash families");
}

#[test]
fn sigma_signature_is_bound_to_value_and_session() {
    let _serial = serial();
    let (mut tee, _fhe, ttp, _s1) = mk_tee();
    let sid = fresh_sid();
    let sig = ttp.signer.sign(&sigma_msg(&sid, 2));
    assert_err(tee.register_sigma(&sid, 3, &sig), "bad TTP signature");
    assert_err(tee.register_sigma(&fresh_sid(), 2, &sig), "bad TTP signature");
    let t_sig = ttp.signer.sign(&t_msg(&sid, 0, &Default::default()));
    assert_err(tee.register_sigma(&sid, 2, &t_sig), "bad TTP signature");
    assert_err(tee.register_sigma(&sid, 2, &[0u8; 64]), "bad TTP signature");
    tee.register_sigma(&sid, 2, &sig).unwrap();
    assert_err(tee.register_sigma(&sid, 2, &sig), "already registered");
    assert_err(tee.submit_host_input(mk_host_input(sid)), "sigma already registered");
}

#[test]
fn eval_gates_failures_and_replay() {
    let _serial = serial();
    let (mut tee, fhe, ttp, s1) = mk_tee();
    let sid = fresh_sid();
    let e_b = [bits_ct(&tee, &fhe, 1)];
    let sig = sign_eval(&s1, &sid, &e_b);
    tee.submit_host_input(mk_host_input(sid)).unwrap();
    assert_err(tee.process_eval(&sid, &e_b, &sig), "sigma not registered");
    register(&mut tee, &ttp, &sid, 0);
    assert_err(tee.process_eval(&sid, &e_b, &[0u8; 64]), "bad S1 signature");

    let other = fresh_sid();
    assert_err(tee.process_eval(&other, &e_b, &sign_eval(&s1, &other, &e_b)), "sid mismatch");

    let two = [e_b[0].clone(), e_b[0].clone()];
    assert_err(tee.process_eval(&sid, &two, &sign_eval(&s1, &sid, &two)), "ciphertext groups");

    // Slot non booleani: errore, e lo stato non viene consumato.
    let junk = [fhe.pack_key(tee.ctx(), &[3u8; 32]).unwrap()];
    assert_err(tee.process_eval(&sid, &junk, &sign_eval(&s1, &sid, &junk)), "non booleano");
    assert_eq!(tee.used_sid_count(), 0);

    let sealed = tee.process_eval(&sid, &e_b, &sig).unwrap();
    assert_eq!(tee.used_sid_count(), 1);
    assert_err(tee.process_eval(&sid, &e_b, &sig), "sid already used");

    let tokens = open_tokens(&[0u8; 32], &sid, &sealed).unwrap();
    assert!(tokens.len() == 1 && tokens[0] != [0u8; 32]);
    assert!(open_tokens(&[1u8; 32], &sid, &sealed).is_err());
    assert!(open_tokens(&[0u8; 32], &other, &sealed).is_err());
}

#[test]
fn quote_binds_session_and_pinned_keys() {
    let _serial = serial();
    let (tee, _fhe, ttp, s1) = mk_tee();
    let att = MockAttestation::new();
    let sid = fresh_sid();
    let quote = tee.quote(&att, &sid);
    let (a, b) = (ttp.signer.verifying_key_bytes(), s1.verifying_key_bytes());
    assert!(att.verify(&report_data(&sid, &a, &b), &quote));
    assert!(!att.verify(&report_data(&fresh_sid(), &a, &b), &quote));
    assert!(!att.verify(&report_data(&sid, &b, &a), &quote));
}

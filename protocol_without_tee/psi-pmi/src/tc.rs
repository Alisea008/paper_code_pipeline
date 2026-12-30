//! Algorithm 2 over Transieve's bit-oriented transciphers (TFHE boolean/shortint).
//! Pasta/BFV stays in `psi`. `run_alg2` simulates the CMUX; `run_alg2_pbs` evaluates
//! it with a tree of bootstrapped MUX gates, so only the result bits are decrypted.

use std::collections::HashSet;
use std::time::Instant;

use rayon::prelude::*;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use transieve::circuit::ThresholdCircuit;
use transieve::cipher::{Cipher, CipherShortint, CipherSpec, DecryptTimings, ShortintKeys};

use crate::bloom::HashFamilies;
use crate::cmux::{lookup, Cmux};
use crate::ot::{ot_phase1, ot_phase2_with_sigma, ot_phase3, ot_phase4, TAG_BITS};
use crate::psi::{validate, DataOwnerInput, E2eConfig, E2eResultAlt};
use crate::sim::NonceDomain;
use crate::types::{fresh_sid, fresh_token, Sid};
use crate::{Error, Result};

/// Homomorphic side of one transcipher backend.
pub trait BitBackend: Sync {
    type Ct: Clone + Send + Sync;
    fn cipher(&self) -> CipherSpec;
    fn encrypt(&self, bit: bool) -> Self::Ct;
    fn transcipher(&self, key: &[Self::Ct], data: &[bool]) -> (Vec<Self::Ct>, DecryptTimings);
    fn decrypt(&self, ct: &Self::Ct) -> bool;
    /// n-of-n AND over the parties, then decryption: (bits, AND s, decrypt s).
    fn and_decrypt(&self, parties: &[Vec<Self::Ct>]) -> (Vec<bool>, f64, f64);
    fn ct_bytes(&self, ct: &Self::Ct) -> usize;
    /// `if_one` when `sel` is 1, else `if_zero` (bootstrapped under FHE).
    fn mux(&self, sel: &Self::Ct, if_one: &Self::Ct, if_zero: &Self::Ct) -> Self::Ct;
    fn and(&self, a: &Self::Ct, b: &Self::Ct) -> Self::Ct;
    /// Public encryption of 0, usable without the client key.
    fn zero(&self) -> Self::Ct;
}

struct Gates<'a, B>(&'a B);

impl<B: BitBackend> Cmux for Gates<'_, B> {
    type Selector = B::Ct;
    type Value = B::Ct;
    fn cmux(&self, sel: &B::Ct, if_one: &B::Ct, if_zero: &B::Ct) -> B::Ct {
        self.0.mux(sel, if_one, if_zero)
    }
}

pub struct Boolean {
    pub cipher: Cipher,
    pub keys: transieve::fhe::Keys,
}

impl BitBackend for Boolean {
    type Ct = transieve::cipher::EncBit;
    fn cipher(&self) -> CipherSpec {
        CipherSpec::Boolean(self.cipher)
    }
    fn encrypt(&self, bit: bool) -> Self::Ct {
        self.keys.client_key.encrypt(bit)
    }
    fn transcipher(&self, key: &[Self::Ct], data: &[bool]) -> (Vec<Self::Ct>, DecryptTimings) {
        self.cipher.decrypt_homomorphic_timed(&self.keys.server_key, key, data)
    }
    fn decrypt(&self, ct: &Self::Ct) -> bool {
        self.keys.client_key.decrypt(ct)
    }
    fn and_decrypt(&self, parties: &[Vec<Self::Ct>]) -> (Vec<bool>, f64, f64) {
        let c = ThresholdCircuit::new(parties.len(), parties.len());
        let (bits, t) = transieve::fhe::evaluate_sop_boolean(&self.keys, parties, &c);
        (bits, t.evaluate_s, t.decrypt_s)
    }
    fn ct_bytes(&self, ct: &Self::Ct) -> usize {
        bincode::serialized_size(ct).map_or(0, |v| v as usize)
    }
    fn mux(&self, sel: &Self::Ct, if_one: &Self::Ct, if_zero: &Self::Ct) -> Self::Ct {
        self.keys.server_key.mux(sel, if_one, if_zero)
    }
    fn and(&self, a: &Self::Ct, b: &Self::Ct) -> Self::Ct {
        // MUX(a, b, a) = a AND b
        self.keys.server_key.mux(a, b, a)
    }
    fn zero(&self) -> Self::Ct {
        self.keys.server_key.trivial_encrypt(false)
    }
}

pub struct Shortint {
    pub cipher: CipherShortint,
    pub keys: ShortintKeys,
}

impl BitBackend for Shortint {
    type Ct = transieve::cipher::EncBitShortint;
    fn cipher(&self) -> CipherSpec {
        CipherSpec::Shortint(self.cipher)
    }
    fn encrypt(&self, bit: bool) -> Self::Ct {
        self.keys.encrypt_bit(bit)
    }
    fn transcipher(&self, key: &[Self::Ct], data: &[bool]) -> (Vec<Self::Ct>, DecryptTimings) {
        self.cipher.decrypt_homomorphic_timed(&self.keys, key, data)
    }
    fn decrypt(&self, ct: &Self::Ct) -> bool {
        self.keys.decrypt_bit(ct)
    }
    fn and_decrypt(&self, parties: &[Vec<Self::Ct>]) -> (Vec<bool>, f64, f64) {
        let c = ThresholdCircuit::new(parties.len(), parties.len());
        let (bits, t) = transieve::fhe_shortint::evaluate_sop_shortint(&self.keys, parties, &c);
        (bits, t.evaluate_s, t.decrypt_s)
    }
    fn ct_bytes(&self, ct: &Self::Ct) -> usize {
        bincode::serialized_size(ct).map_or(0, |v| v as usize)
    }
    fn mux(&self, sel: &Self::Ct, if_one: &Self::Ct, if_zero: &Self::Ct) -> Self::Ct {
        // if_zero XOR (sel AND (if_one XOR if_zero)): three bootstraps
        let sk = &self.keys.server_key;
        let diff = sk.bitxor(if_one, if_zero);
        let picked = sk.bitand(sel, &diff);
        sk.bitxor(if_zero, &picked)
    }
    fn and(&self, a: &Self::Ct, b: &Self::Ct) -> Self::Ct {
        self.keys.server_key.bitand(a, b)
    }
    fn zero(&self) -> Self::Ct {
        self.keys.server_key.create_trivial(0)
    }
}

/// No FHE: runs the protocol logic in plaintext, for tests of any cipher.
pub struct Clear(pub CipherSpec);

impl BitBackend for Clear {
    type Ct = bool;
    fn cipher(&self) -> CipherSpec {
        self.0
    }
    fn encrypt(&self, bit: bool) -> bool {
        bit
    }
    fn transcipher(&self, key: &[bool], data: &[bool]) -> (Vec<bool>, DecryptTimings) {
        // Stream XOR: encrypting the ciphertext again recovers the plaintext
        (self.0.encrypt_stream(key, data), DecryptTimings::default())
    }
    fn decrypt(&self, ct: &bool) -> bool {
        *ct
    }
    fn and_decrypt(&self, parties: &[Vec<bool>]) -> (Vec<bool>, f64, f64) {
        let bits = (0..parties[0].len()).map(|i| parties.iter().all(|p| p[i])).collect();
        (bits, 0.0, 0.0)
    }
    fn ct_bytes(&self, _: &bool) -> usize {
        1
    }
    fn mux(&self, sel: &bool, if_one: &bool, if_zero: &bool) -> bool {
        if *sel { *if_one } else { *if_zero }
    }
    fn and(&self, a: &bool, b: &bool) -> bool {
        *a && *b
    }
    fn zero(&self) -> bool {
        false
    }
}

/// Transieve's ciphers use a fixed all-zero IV/nonce, so every message needs its
/// own key, bound to the session, the purpose and the hash family.
pub fn message_key(k_sym: &[u8], sid: &Sid, domain: NonceDomain, hu: usize, bits: usize) -> Vec<bool> {
    let mut h = sha3::Shake256::default();
    h.update(b"PSI-PMI/TC/key/v1");
    h.update(sid);
    h.update(&[domain as u8]);
    h.update(&(hu as u64).to_le_bytes());
    h.update(k_sym);
    let mut buf = vec![0u8; bits.div_ceil(8)];
    h.finalize_xof().read(&mut buf);
    unpack(&buf, bits)
}

fn pack(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0, |a, (i, &b)| a | ((b as u8) << i)))
        .collect()
}

fn unpack(bytes: &[u8], n: usize) -> Vec<bool> {
    (0..n).map(|i| (bytes[i / 8] >> (i % 8)) & 1 == 1).collect()
}

pub fn run_alg2<B: BitBackend>(
    fhe: &B,
    fhe_setup_s: f64,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResultAlt> {
    run(fhe, fhe_setup_s, cfg, do_inputs, false)
}

/// Alg 2 with a real homomorphic lookup: (n_bits - 1) MUX per (element, hash).
/// In the result, `cmux_sim_s` is the lookup plus decryption of the result bits.
pub fn run_alg2_pbs<B: BitBackend>(
    fhe: &B,
    fhe_setup_s: f64,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResultAlt> {
    run(fhe, fhe_setup_s, cfg, do_inputs, true)
}

fn run<B: BitBackend>(
    fhe: &B,
    fhe_setup_s: f64,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
    pbs: bool,
) -> Result<E2eResultAlt> {
    validate(cfg, &do_inputs)?;
    let t_run = Instant::now();
    let cipher = fhe.cipher();
    let (n, u, h) = (do_inputs.len(), cfg.u, cfg.hash_k);
    let sid = fresh_sid();
    let hashes = HashFamilies::new(cfg.seeds.clone(), h);
    let mut seen = HashSet::new();
    let do1: Vec<&[u8]> = do_inputs[0]
        .elements
        .iter()
        .map(Vec::as_slice)
        .filter(|x| seen.insert(*x))
        .collect();
    let m1 = do1.len();
    let width = ((usize::BITS - cfg.n_bits.saturating_sub(1).leading_zeros()) as usize).max(1);
    let idx_len = m1 * h * width;
    let key = |a: usize, d: NonceDomain, hu: usize| {
        message_key(&do_inputs[a].k_sym, &sid, d, hu, cipher.key_bits())
    };

    // Each DO sends FHE(key) for every family, because it does not know sigma
    let t0 = Instant::now();
    let enc_keys = |a: usize, d: NonceDomain| -> Vec<Vec<B::Ct>> {
        (0..u).map(|hu| key(a, d, hu).iter().map(|&b| fhe.encrypt(b)).collect()).collect()
    };
    let filter_keys: Vec<_> = (0..n).map(|a| enc_keys(a, NonceDomain::Filter)).collect();
    let index_keys = enc_keys(0, NonceDomain::Index);
    let pack_key_s = t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    let filters: Vec<Vec<Vec<u8>>> = (0..n)
        .map(|a| {
            (0..u)
                .map(|hu| {
                    let mut bits = vec![false; cfg.n_bits];
                    for x in &do_inputs[a].elements {
                        for p in hashes.get(hu).positions(x, cfg.n_bits) {
                            bits[p] = true;
                        }
                    }
                    pack(&cipher.encrypt_stream(&key(a, NonceDomain::Filter, hu), &bits))
                })
                .collect()
        })
        .collect();
    let indices: Vec<Vec<u8>> = (0..u)
        .map(|hu| {
            let bits: Vec<bool> = do1
                .iter()
                .flat_map(|x| hashes.get(hu).positions(x, cfg.n_bits))
                .flat_map(|p| (0..width).map(move |k| (p >> k) & 1 == 1))
                .collect();
            pack(&cipher.encrypt_stream(&key(0, NonceDomain::Index, hu), &bits))
        })
        .collect();
    let sim_enc_s = t0.elapsed().as_secs_f64();

    // n filter OTs and one index OT, all with the same sigma
    let t0 = Instant::now();
    let mut rng = rand::thread_rng();
    let sigma = rand::Rng::gen_range(&mut rng, 0..u);
    let mut ot = |msgs: &[Vec<u8>]| -> Result<Vec<u8>> {
        let (state, p1) = ot_phase1(u, &mut rng);
        let out = ot_phase2_with_sigma(u, &p1, sigma, &mut rng)?;
        let cts = ot_phase3(&state, &out.pk0_bytes, msgs)?;
        ot_phase4(&out.t, &cts).map(|(_, m)| m)
    };
    let m_filters: Vec<Vec<u8>> = filters.iter().map(|m| ot(m)).collect::<Result<_>>()?;
    let m_index = ot(&indices)?;
    let ot_s = t0.elapsed().as_secs_f64();

    let t0 = Instant::now();
    let cts: Vec<Vec<B::Ct>> = (0..n)
        .into_par_iter()
        .map(|a| fhe.transcipher(&filter_keys[a][sigma], &unpack(&m_filters[a], cfg.n_bits)).0)
        .collect();
    let index_ct = fhe.transcipher(&index_keys[sigma], &unpack(&m_index, idx_len)).0;
    let transcipher_s = t0.elapsed().as_secs_f64();
    if cts.iter().any(|c| c.len() < cfg.n_bits) || index_ct.len() < idx_len {
        return Err(Error::Fhe("transcipher returned too few bits".into()));
    }
    let cts: Vec<Vec<B::Ct>> = cts.into_iter().map(|mut c| { c.truncate(cfg.n_bits); c }).collect();

    let (hit, eval_and_s, cmux_sim_s) = if pbs {
        // S_1: encrypted AND of the filters; nothing is decrypted here
        let t0 = Instant::now();
        let e_b: Vec<B::Ct> = (0..cfg.n_bits)
            .into_par_iter()
            .map(|i| cts[1..].iter().fold(cts[0][i].clone(), |acc, c| fhe.and(&acc, &c[i])))
            .collect();
        let eval_and_s = t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        let e_r: Vec<B::Ct> = index_ct[..idx_len]
            .par_chunks(width)
            .map(|sel| {
                lookup(&Gates(fhe), &e_b, sel, fhe.zero())
                    .ok_or_else(|| Error::Invalid("filter larger than the MUX tree".into()))
            })
            .collect::<Result<_>>()?;
        // DO_1: decrypts the m1*h result bits only
        let hit: Vec<bool> = e_r.iter().map(|c| fhe.decrypt(c)).collect();
        (hit, eval_and_s, t0.elapsed().as_secs_f64())
    } else {
        let (b_bits, eval_and_s, decrypt_s) = fhe.and_decrypt(&cts);
        let t0 = Instant::now();
        let a_bits: Vec<bool> = index_ct.iter().take(idx_len).map(|c| fhe.decrypt(c)).collect();
        let mut hit = Vec::with_capacity(m1 * h);
        for chunk in a_bits.chunks(width) {
            let idx = chunk.iter().enumerate().fold(0usize, |a, (k, &b)| a | ((b as usize) << k));
            hit.push(*b_bits.get(idx).ok_or_else(|| Error::Protocol(format!("index {idx} out of range")))?);
        }
        (hit, eval_and_s, decrypt_s + t0.elapsed().as_secs_f64())
    };

    let do1_out: Vec<(Vec<u8>, [u8; 32])> = (0..m1)
        .map(|j| {
            let inside = (0..h).all(|l| hit[j * h + l]);
            (do1[j].to_vec(), if inside { fresh_token() } else { [0u8; 32] })
        })
        .collect();
    let sets: Vec<HashSet<&[u8]>> = do_inputs
        .iter()
        .map(|d| d.elements.iter().map(Vec::as_slice).collect())
        .collect();
    let expected: Vec<Vec<u8>> = do1
        .iter()
        .filter(|x| sets.iter().all(|s| s.contains(**x)))
        .map(|x| x.to_vec())
        .collect();
    let found: Vec<Vec<u8>> =
        do1_out.iter().filter(|(_, t)| *t != [0u8; 32]).map(|(x, _)| x.clone()).collect();
    let false_positives = found.iter().filter(|x| !expected.contains(*x)).count();
    let false_negatives = expected.iter().filter(|x| !found.contains(*x)).count();

    // ct_size = one FHE bit times n_bits; upload = OT messages + FHE keys
    let bit_bytes = fhe.ct_bytes(&filter_keys[0][0][0]);
    let ct_size_bytes = bit_bytes * cfg.n_bits;
    let ot_ctrl = (u - 1) * 32 + 96;
    let comm_total_bytes = (n + 1) * ot_ctrl
        + n * u * (m_filters[0].len() + TAG_BITS / 8)
        + u * (m_index.len() + TAG_BITS / 8)
        + (n + 1) * u * cipher.key_bits() * bit_bytes
        + n * ct_size_bytes
        // S_1 -> DO_1: the encrypted result bits
        + if pbs { m1 * h * bit_bytes } else { 0 };

    let block = cipher.block_bits().max(1);
    Ok(E2eResultAlt {
        sid,
        sigma,
        do1_out,
        expected_intersection: expected,
        found_intersection: found,
        false_positives,
        false_negatives,
        n_b_blocks: cfg.n_bits.div_ceil(block),
        n_a_blocks: idx_len.div_ceil(block),
        total_s: t_run.elapsed().as_secs_f64(),
        fhe_setup_s,
        pack_key_s,
        sim_enc_s,
        ot_s,
        transcipher_s,
        eval_and_s,
        cmux_sim_s,
        ct_size_bytes,
        comm_total_bytes,
    })
}

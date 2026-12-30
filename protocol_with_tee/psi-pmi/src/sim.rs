use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Nonce};
use rand::RngCore;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};
use zeroize::Zeroize;

use crate::types::Sid;

pub const SIM_NONCE_LEN: usize = 12;

pub trait SymmetricCipher {
    fn enc(&self, key: &[u8], nonce: &[u8; SIM_NONCE_LEN], pt: &[u8]) -> Vec<u8>;
    fn dec(&self, key: &[u8], nonce: &[u8; SIM_NONCE_LEN], ct: &[u8]) -> Option<Vec<u8>>;
}

pub struct Sim;
impl Sim {
    pub fn fresh_nonce() -> [u8; SIM_NONCE_LEN] {
        let mut n = [0u8; SIM_NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut n);
        n
    }
}

impl SymmetricCipher for Sim {
    fn enc(&self, key: &[u8], nonce: &[u8; SIM_NONCE_LEN], pt: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).expect("key len");
        let nonce = Nonce::from_slice(nonce);
        cipher.encrypt(nonce, Payload { msg: pt, aad: b"PSI-PMI/SIM/v1" }).expect("enc")
    }
    fn dec(&self, key: &[u8], nonce: &[u8; SIM_NONCE_LEN], ct: &[u8]) -> Option<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
        let nonce = Nonce::from_slice(nonce);
        cipher.decrypt(nonce, Payload { msg: ct, aad: b"PSI-PMI/SIM/v1" }).ok()
    }
}

pub fn enc_with_nonce(key: &[u8], pt: &[u8]) -> Vec<u8> {
    let nonce = Sim::fresh_nonce();
    let ct = Sim.enc(key, &nonce, pt);
    let mut out = Vec::with_capacity(SIM_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn dec_with_nonce(key: &[u8], input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < SIM_NONCE_LEN { return None; }
    let (nb, ct) = input.split_at(SIM_NONCE_LEN);
    let nonce: [u8; SIM_NONCE_LEN] = nb.try_into().ok()?;
    Sim.dec(key, &nonce, ct)
}

// -------------------------------------------------------------------------
// Derivazioni di chiavi e nonce
// -------------------------------------------------------------------------

fn shake32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Chiave AEAD per D1' (mai `k_sym` grezza: e' anche il seme della chiave PASTA).
pub fn d1_key(k_sym: &[u8]) -> [u8; 32] {
    shake32(&[b"PSI-PMI/v2/D1/key", k_sym])
}

/// Chiave AEAD per l'output TEE -> DO_1.
pub fn output_key(k_sym: &[u8]) -> [u8; 32] {
    shake32(&[b"PSI-PMI/v2/out/key", k_sym])
}

/// Chiave (a bit) dei cifrari TFHE. Transieve fissa IV/nonce/contatore a zero,
/// quindi l'unicita' del keystream e' data da una chiave diversa per
/// (sessione, parte, famiglia).
pub fn stream_key_bits(k_sym: &[u8], sid: &Sid, party: usize, family: usize, n: usize) -> Vec<bool> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/v2/stream/key");
    h.update(&(k_sym.len() as u64).to_le_bytes());
    h.update(k_sym);
    h.update(sid);
    h.update(&(party as u64).to_le_bytes());
    h.update(&(family as u64).to_le_bytes());
    let mut buf = vec![0u8; n.div_ceil(8)];
    h.finalize_xof().read(&mut buf);
    let bits = (0..n).map(|i| (buf[i / 8] >> (i % 8)) & 1 == 1).collect();
    buf.zeroize();
    bits
}

/// Nonce PASTA legato a sessione, parte e famiglia hash.
pub fn pasta_nonce(sid: &Sid, party: usize, family: usize) -> [u64; 2] {
    let h = shake32(&[
        b"PSI-PMI/v2/Pasta/nonce",
        sid,
        &(party as u64).to_le_bytes(),
        &(family as u64).to_le_bytes(),
    ]);
    [
        u64::from_le_bytes(h[0..8].try_into().unwrap()),
        u64::from_le_bytes(h[8..16].try_into().unwrap()),
    ]
}

// -------------------------------------------------------------------------
// SIM "Pasta-shaped" usata dal transcipher.
// -------------------------------------------------------------------------

use transieve::cipher::bfv::pasta::P;

/// Deriva 2t field element mod P da k_sym. Stessa derivazione in
/// `pasta_fhe::pack_key` e `pasta_sim::enc_blocks`.
pub fn derive_pasta_key(k_sym: &[u8], t: usize) -> Vec<u64> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/Pasta/key/v1");
    h.update(k_sym);
    let mut r = h.finalize_xof();
    let mut buf = vec![0u8; 8 * 2 * t];
    r.read(&mut buf);
    let key = buf
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()) % P)
        .collect();
    buf.zeroize();
    key
}

pub mod pasta_sim {
    use super::derive_pasta_key;
    use transieve::cipher::bfv::pasta::PastaParams;
    use zeroize::Zeroize;

    /// Multi-block encryption. Splits `bits` into chunks of `params.t` bits,
    /// pads each to `t` field elements and encrypts chunk `b` with the
    /// keystream of (`nonce`, block counter `b`). `nonce` MUST be unique per
    /// (key, message): use `pasta_nonce`.
    ///
    /// Returns one `Vec<u8>` per block, each of size `t * 8` bytes.
    pub fn enc_blocks(
        bits: &[u8],
        k_sym: &[u8],
        nonce: [u64; 2],
        params: PastaParams,
    ) -> Vec<Vec<u8>> {
        use rayon::prelude::*;
        use transieve::cipher::bfv::pasta::keystream_block;

        let t = params.t;
        let n_blocks = bits.len().div_ceil(t);
        let mut key = derive_pasta_key(k_sym, t);

        let out = (0..n_blocks)
            .into_par_iter()
            .map(|b| {
                let ks = keystream_block(&key, nonce, b as u64, params);
                let s = b * t;
                let words: Vec<u64> = (0..t)
                    .map(|i| {
                        let m = if s + i < bits.len() { (bits[s + i] & 1) as u64 } else { 0 };
                        (m + ks[i]) % super::P
                    })
                    .collect();
                words_to_bytes(&words)
            })
            .collect();
        key.zeroize();
        out
    }

    pub fn words_to_bytes(words: &[u64]) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 8);
        for w in words { out.extend_from_slice(&w.to_le_bytes()); }
        out
    }

    pub fn bytes_to_words(bytes: &[u8]) -> Vec<u64> {
        bytes
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()) % super::P)
            .collect()
    }
}

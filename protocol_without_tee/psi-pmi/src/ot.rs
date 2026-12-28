use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand::Rng;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::{Error, Result};

pub const TAG_BITS: usize = 128;

fn h_ct(k: &RistrettoPoint, j: usize, out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/OT/Hct/v1");
    h.update(&k.compress().to_bytes());
    h.update(&(j as u64).to_le_bytes());
    let mut r = h.finalize_xof();
    let mut buf = vec![0u8; out_len];
    r.read(&mut buf);
    buf
}

// The tag covers the ciphertext, so a party without the OT key cannot flip bits
fn h_tag(k: &RistrettoPoint, j: usize, ct: &[u8]) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/OT/Htag/v2");
    h.update(&k.compress().to_bytes());
    h.update(&(j as u64).to_le_bytes());
    h.update(&(ct.len() as u64).to_le_bytes());
    h.update(ct);
    let mut buf = vec![0u8; TAG_BITS / 8];
    h.finalize_xof().read(&mut buf);
    buf
}

fn point_from_bytes(b: &[u8]) -> Result<RistrettoPoint> {
    let arr: [u8; 32] = b.try_into().map_err(|_| Error::Invalid("point len".into()))?;
    let p = CompressedRistretto(arr)
        .decompress()
        .ok_or_else(|| Error::Invalid("invalid ristretto point".into()))?;
    // The identity would make the derived keys publicly computable
    if p == RistrettoPoint::identity() {
        return Err(Error::Invalid("identity point".into()));
    }
    Ok(p)
}

pub struct OtDoState {
    pub r: Scalar,
    pub c: Vec<RistrettoPoint>,
    pub u: usize,
}

impl Drop for OtDoState {
    fn drop(&mut self) {
        // A3: wipe the OT scalar r on drop. The points `c` are public.
        use zeroize::Zeroize;
        self.r.zeroize();
    }
}

pub struct OtPhase1Msg {
    pub c: Vec<Vec<u8>>,
    pub g_r: Vec<u8>,
}

pub fn ot_phase1(
    u: usize,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> (OtDoState, OtPhase1Msg) { 
    assert!(u >= 1);
    let r = Scalar::random(rng);
    let mut c = Vec::with_capacity(u);
    c.push(RISTRETTO_BASEPOINT_POINT);
    for _ in 1..u { c.push(RistrettoPoint::random(rng)); }
    let g_r = (RISTRETTO_BASEPOINT_POINT * r).compress().to_bytes().to_vec();
    let c_ser: Vec<Vec<u8>> = c[1..].iter().map(|p| p.compress().to_bytes().to_vec()).collect();
    (OtDoState { r, c, u }, OtPhase1Msg { c: c_ser, g_r })
}

pub struct OtTtpOutput {
    pub pk0_bytes: Vec<u8>,
    pub t: RistrettoPoint,
    pub sigma: usize,
}

pub fn ot_phase2(
    u: usize,
    phase1: &OtPhase1Msg,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> Result<OtTtpOutput> {
    if u == 0 {
        return Err(Error::Invalid("u must be >= 1".into()));
    }
    let sigma = rng.gen_range(0..u);
    ot_phase2_with_sigma(u, phase1, sigma, rng)
}

pub fn ot_phase2_with_sigma(
    u: usize,
    phase1: &OtPhase1Msg,
    sigma: usize,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> Result<OtTtpOutput> {
    if sigma >= u || phase1.c.len() + 1 != u {
        return Err(Error::Invalid("sigma or phase-1 length out of range".into()));
    }
    let mut k = Scalar::random(rng);
    let g_r = point_from_bytes(&phase1.g_r)?;
    let t = g_r * k;
    let pk_sigma = RISTRETTO_BASEPOINT_POINT * k;

    let pk0 = if sigma == 0 {
        pk_sigma
    } else {
        let c_sigma = point_from_bytes(&phase1.c[sigma - 1])?;
        c_sigma - pk_sigma
    };
    k.zeroize();

    Ok(OtTtpOutput {
        pk0_bytes: pk0.compress().to_bytes().to_vec(),
        t,
        sigma,
    })
}

#[derive(Clone)]
pub struct OtCiphertext {
    pub ct: Vec<u8>,
    pub tag: Vec<u8>,
}

pub fn ot_phase3(
    state: &OtDoState,
    pk0_bytes: &[u8],
    messages: &[Vec<u8>],
) -> Result<Vec<OtCiphertext>> {
    if messages.len() != state.u {
        return Err(Error::Invalid("expected exactly u messages".into()));
    }
    let pk0 = point_from_bytes(pk0_bytes)?;
    let mut k0 = pk0 * state.r;
    let mut out = Vec::with_capacity(state.u);
    for (j, msg) in messages.iter().enumerate() {
        let mut k_j = if j == 0 { k0 } else { state.c[j] * state.r - k0 };
        let mut ct = h_ct(&k_j, j, msg.len());
        for (a, b) in ct.iter_mut().zip(msg) {
            *a ^= b;
        }
        let tag = h_tag(&k_j, j, &ct);
        out.push(OtCiphertext { ct, tag });
        k_j.zeroize();
    }
    k0.zeroize();
    Ok(out)
}

pub fn ot_phase4(t: &RistrettoPoint, cts: &[OtCiphertext]) -> Result<(usize, Vec<u8>)> {
    let mut found = None;
    let mut matches = 0usize;
    // No early exit, constant-time tag comparison
    for (j, c) in cts.iter().enumerate() {
        if bool::from(h_tag(t, j, &c.ct).ct_eq(&c.tag)) {
            matches += 1;
            found = Some(j);
        }
    }
    let j = match (matches, found) {
        (1, Some(j)) => j,
        (0, _) => return Err(Error::Protocol("no tag match".into())),
        _ => return Err(Error::Protocol("ambiguous tag match".into())),
    };
    let mut m = h_ct(t, j, cts[j].ct.len());
    for (a, b) in m.iter_mut().zip(&cts[j].ct) {
        *a ^= b;
    }
    Ok((j, m))
}

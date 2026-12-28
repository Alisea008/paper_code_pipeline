use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand::Rng;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};

use crate::{Error, Result};

pub const TAG_BITS: usize = 128;

// `ctx` lega il trasferimento a sessione e parte (sid || indice DO).
fn h_ct(k: &RistrettoPoint, ctx: &[u8], j: usize, out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/OT/Hct/v2");
    h.update(&(ctx.len() as u64).to_le_bytes());
    h.update(ctx);
    h.update(&k.compress().to_bytes());
    h.update(&(j as u64).to_le_bytes());
    let mut r = h.finalize_xof();
    let mut buf = vec![0u8; out_len];
    r.read(&mut buf);
    buf
}

// Il tag copre anche il ciphertext: una modifica in transito viene rilevata.
fn h_tag(k: &RistrettoPoint, ctx: &[u8], j: usize, ct: &[u8]) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/OT/Htag/v2");
    h.update(&(ctx.len() as u64).to_le_bytes());
    h.update(ctx);
    h.update(&k.compress().to_bytes());
    h.update(&(j as u64).to_le_bytes());
    h.update(ct);
    let mut r = h.finalize_xof();
    let mut buf = vec![0u8; TAG_BITS / 8];
    r.read(&mut buf);
    buf
}

fn point_from_bytes(b: &[u8]) -> Result<RistrettoPoint> {
    let arr: [u8; 32] = b.try_into().map_err(|_| Error::Invalid("point len".into()))?;
    let p = CompressedRistretto(arr).decompress()
        .ok_or_else(|| Error::Invalid("invalid ristretto point".into()))?;
    if p == RistrettoPoint::default() {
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
        return Err(Error::Invalid("bad sigma or phase-1 length".into()));
    }
    let k = Scalar::random(rng);
    let g_r = point_from_bytes(&phase1.g_r)?;
    let t = g_r * k;
    let pk_sigma = RISTRETTO_BASEPOINT_POINT * k;

    let pk0 = if sigma == 0 {
        pk_sigma
    } else {
        let c_sigma = point_from_bytes(&phase1.c[sigma - 1])?;
        c_sigma - pk_sigma
    };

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
    ctx: &[u8],
) -> Result<Vec<OtCiphertext>> {
    if messages.len() != state.u {
        return Err(Error::Invalid("expected u messages".into()));
    }
    let pk0 = point_from_bytes(pk0_bytes)?;
    let k0 = pk0 * state.r;
    Ok(messages
        .iter()
        .enumerate()
        .map(|(j, m)| {
            let k_j = if j == 0 { k0 } else { state.c[j] * state.r - k0 };
            let mut ct = h_ct(&k_j, ctx, j, m.len());
            for (a, b) in ct.iter_mut().zip(m) { *a ^= b; }
            let tag = h_tag(&k_j, ctx, j, &ct);
            OtCiphertext { ct, tag }
        })
        .collect())
}

pub fn ot_phase4(t: &RistrettoPoint, cts: &[OtCiphertext], ctx: &[u8]) -> Result<(usize, Vec<u8>)> {
    let (j, c) = cts
        .iter()
        .enumerate()
        .find(|(j, c)| h_tag(t, ctx, *j, &c.ct) == c.tag)
        .ok_or_else(|| Error::Protocol("no tag match".into()))?;
    let mut m = h_ct(t, ctx, j, c.ct.len());
    for (a, b) in m.iter_mut().zip(&c.ct) {
        *a ^= b;
    }
    Ok((j, m))
}

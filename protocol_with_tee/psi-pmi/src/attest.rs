//! Attestazione del TEE. L'unica implementazione e' un MOCK: non offre alcuna
//! garanzia hardware. Serve a fissare il punto di integrazione (TDX, SEV-SNP,
//! ...) e il controllo che DO_1 fa prima di consegnare `k_sym`.

use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};

use crate::sig::{Ed25519Signer, Ed25519Verifier, Signer, Verifier};
use crate::types::Sid;

pub trait Attestation: Send + Sync {
    fn quote(&self, report_data: &[u8; 32]) -> Vec<u8>;
    fn verify(&self, report_data: &[u8; 32], quote: &[u8]) -> bool;
}

/// Dati legati al quote: sessione e chiavi di verifica fissate nel TEE.
pub fn report_data(sid: &Sid, ttp_vk: &[u8], s1_vk: &[u8]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/v2/attest");
    h.update(sid);
    for k in [ttp_vk, s1_vk] {
        h.update(&(k.len() as u64).to_le_bytes());
        h.update(k);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// SOLO TEST/SIMULAZIONE: la "radice hardware" e' una chiave generata in RAM.
pub struct MockAttestation(Ed25519Signer);

impl MockAttestation {
    pub fn new() -> Self { Self(Ed25519Signer::generate()) }
}

impl Default for MockAttestation {
    fn default() -> Self { Self::new() }
}

impl Attestation for MockAttestation {
    fn quote(&self, report_data: &[u8; 32]) -> Vec<u8> {
        self.0.sign(report_data)
    }
    fn verify(&self, report_data: &[u8; 32], quote: &[u8]) -> bool {
        Ed25519Verifier::from_bytes(&self.0.verifying_key_bytes())
            .is_some_and(|v| v.verify(report_data, quote))
    }
}

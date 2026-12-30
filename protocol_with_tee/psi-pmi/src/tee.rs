use std::collections::HashSet;

use fhe::bfv::Ciphertext;
use rayon::prelude::*;
use zeroize::Zeroize;

use crate::attest::{report_data, Attestation};
use crate::bloom::HashFamilies;
use crate::pasta_fhe::{ct_fingerprint_multi, PastaFhe, TransievePasta};
use crate::sig::Verifier;
use crate::sim::{d1_key, dec_with_nonce, enc_with_nonce, output_key};
use crate::ttp::{eval_msg, sigma_msg};
use crate::types::{fresh_token, Sid, Token};
use crate::{Error, Result};

/// Input di DO_1. In un deploy reale deve viaggiare su un canale autenticato
/// che termina dentro l'enclave attestata.
pub struct TeeHostInputPasta {
    pub sid: Sid,
    /// Dimensione del filtro: fissata da DO_1, non dal chiamante di `Eval`.
    pub n_bits: usize,
    pub d1_prime: Vec<Vec<u8>>,
    pub hashes: HashFamilies,
    pub k_sym: Vec<u8>,
}

impl Drop for TeeHostInputPasta {
    fn drop(&mut self) {
        self.k_sym.zeroize();
        for e in &mut self.d1_prime {
            e.zeroize();
        }
    }
}

/// La parte del TEE che dipende dallo schema FHE: fingerprint e decifratura di
/// E_B. Tutti i controlli di protocollo stanno in [`Tee`], comuni ai backend.
pub trait TeeBackend {
    type Ct;
    fn fingerprint(&self, e_b: &[Self::Ct]) -> Result<Vec<u8>>;
    /// Deve rifiutare un numero di ciphertext incoerente con `n_bits`.
    fn decrypt(&self, e_b: &[Self::Ct], n_bits: usize) -> Result<Vec<bool>>;
}

/// BFV + PASTA-3.
pub struct PastaBackend {
    ctx: transieve::cipher::bfv::pasta::PastaBfv,
    fhe: TransievePasta,
}

impl TeeBackend for PastaBackend {
    type Ct = Ciphertext;

    fn fingerprint(&self, e_b: &[Ciphertext]) -> Result<Vec<u8>> {
        Ok(ct_fingerprint_multi(e_b))
    }

    fn decrypt(&self, e_b: &[Ciphertext], n_bits: usize) -> Result<Vec<bool>> {
        let (fhe, ctx) = (&self.fhe, &self.ctx);
        let per_group = ctx.lanes() * fhe.params.t;
        if e_b.len() != n_bits.div_ceil(per_group) {
            return Err(Error::TeeAbort(format!(
                "expected {} ciphertext groups, got {}", n_bits.div_ceil(per_group), e_b.len()
            )));
        }
        let groups = e_b
            .par_iter()
            .enumerate()
            .map(|(g, ct)| fhe.decrypt_bits(ctx, ct, per_group.min(n_bits - g * per_group)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(groups.concat())
    }
}

pub struct Tee<B: TeeBackend> {
    backend: B,
    ttp_verifier: Box<dyn Verifier>,
    s1_verifier: Box<dyn Verifier>,
    host_input: Option<TeeHostInputPasta>,
    sigma: Option<(Sid, usize)>,
    used_sids: HashSet<Sid>,
}

pub type Tee1Pasta = Tee<PastaBackend>;

impl Tee<PastaBackend> {
    pub fn new(
        ctx: transieve::cipher::bfv::pasta::PastaBfv,
        fhe: TransievePasta,
        ttp_verifier: Box<dyn Verifier>,
        s1_verifier: Box<dyn Verifier>,
    ) -> Self {
        Self::with_backend(PastaBackend { ctx, fhe }, ttp_verifier, s1_verifier)
    }

    pub fn ctx(&self) -> &transieve::cipher::bfv::pasta::PastaBfv {
        &self.backend.ctx
    }
    pub fn fhe(&self) -> &TransievePasta {
        &self.backend.fhe
    }
}

impl<B: TeeBackend> Tee<B> {
    pub fn with_backend(
        backend: B,
        ttp_verifier: Box<dyn Verifier>,
        s1_verifier: Box<dyn Verifier>,
    ) -> Self {
        Self {
            backend,
            ttp_verifier,
            s1_verifier,
            host_input: None,
            sigma: None,
            used_sids: HashSet::new(),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Quote che lega la sessione alle chiavi di verifica fissate in questo TEE.
    pub fn quote(&self, attestation: &dyn Attestation, sid: &Sid) -> Vec<u8> {
        let rd = report_data(sid, &self.ttp_verifier.key_bytes(), &self.s1_verifier.key_bytes());
        attestation.quote(&rd)
    }

    /// Host input. Accettato una sola volta e solo prima di σ.
    pub fn submit_host_input(&mut self, input: TeeHostInputPasta) -> Result<()> {
        if self.sigma.is_some() {
            return Err(Error::TeeAbort("sigma already registered".into()));
        }
        if self.host_input.is_some() {
            return Err(Error::TeeAbort("host input already submitted".into()));
        }
        if input.n_bits == 0 || input.k_sym.len() != 32 {
            return Err(Error::TeeAbort("invalid host input".into()));
        }
        if input.hashes.is_empty() || (0..input.hashes.len()).any(|i| input.hashes.get(i).k() == 0) {
            return Err(Error::TeeAbort("invalid hash families".into()));
        }
        self.host_input = Some(input);
        Ok(())
    }

    /// σ firmato dal TTP. Il messaggio firmato e' ricostruito qui da
    /// (sid, σ): il chiamante non puo' sostituirne nessuno dei due.
    pub fn register_sigma(&mut self, sid: &Sid, sigma: usize, sig: &[u8]) -> Result<()> {
        if !self.ttp_verifier.verify(&sigma_msg(sid, sigma), sig) {
            return Err(Error::TeeAbort("bad TTP signature on sigma".into()));
        }
        if self.sigma.is_some() {
            return Err(Error::TeeAbort("sigma already registered".into()));
        }
        self.sigma = Some((*sid, sigma));
        Ok(())
    }

    /// Unico punto di ingresso per `Eval`. Restituisce i token cifrati per
    /// DO_1 (un token per elemento di D1', nello stesso ordine): l'host non
    /// vede ne' gli elementi ne' l'esito. Il sid e lo stato sono consumati
    /// solo se l'intera valutazione riesce.
    pub fn process_eval(&mut self, sid: &Sid, e_b: &[B::Ct], sig: &[u8]) -> Result<Vec<u8>> {
        if self.used_sids.contains(sid) {
            return Err(Error::TeeAbort("sid already used".into()));
        }
        let fp = self.backend.fingerprint(e_b)?;
        if !self.s1_verifier.verify(&eval_msg(sid, &fp), sig) {
            return Err(Error::TeeAbort("bad S1 signature on Eval".into()));
        }
        let (sigma_sid, sigma) = self
            .sigma
            .ok_or_else(|| Error::TeeAbort("sigma not registered".into()))?;
        let host = self
            .host_input
            .as_ref()
            .ok_or_else(|| Error::TeeAbort("host input missing".into()))?;
        if sigma_sid != *sid || host.sid != *sid {
            return Err(Error::TeeAbort("sid mismatch".into()));
        }
        if sigma >= host.hashes.len() {
            return Err(Error::TeeAbort("sigma out of range".into()));
        }

        let n_bits = host.n_bits;
        let b_bits = self.backend.decrypt(e_b, n_bits)?;

        let family = host.hashes.get(sigma);
        let key = d1_key(&host.k_sym);
        let mut plain = sid.to_vec();
        for ct in &host.d1_prime {
            let mut x = dec_with_nonce(&key, ct)
                .ok_or_else(|| Error::TeeAbort("SIM decrypt failed on D1'".into()))?;
            // Nessun cortocircuito ne' ramo sull'esito di appartenenza.
            let member = family
                .positions(&x, n_bits)
                .iter()
                .fold(true, |acc, &p| acc & b_bits[p]);
            let mask = 0u8.wrapping_sub(member as u8);
            plain.extend(fresh_token().iter().map(|b| b & mask));
            x.zeroize();
        }
        let sealed = enc_with_nonce(&output_key(&host.k_sym), &plain);
        plain.zeroize();
        self.used_sids.insert(*sid);
        self.host_input = None;
        Ok(sealed)
    }

    /// Solo per diagnostica/test.
    pub fn used_sid_count(&self) -> usize {
        self.used_sids.len()
    }
}

/// Lato DO_1: apre l'output del TEE. Token nullo = non nell'intersezione.
pub fn open_tokens(k_sym: &[u8], sid: &Sid, sealed: &[u8]) -> Result<Vec<Token>> {
    let plain = dec_with_nonce(&output_key(k_sym), sealed)
        .ok_or_else(|| Error::Crypto("cannot open TEE output".into()))?;
    let body = plain
        .strip_prefix(sid.as_slice())
        .filter(|b| b.len() % 32 == 0)
        .ok_or_else(|| Error::Protocol("TEE output for another session".into()))?;
    Ok(body.chunks_exact(32).map(|c| c.try_into().unwrap()).collect())
}

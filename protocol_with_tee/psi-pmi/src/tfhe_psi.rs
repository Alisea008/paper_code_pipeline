//! PSI-PMI su TFHE (boolean e shortint) con i cifrari di Transieve.
//!
//! Stesso protocollo di `psi.rs`; cambiano il cifrario dei DO e la valutazione:
//! un ciphertext per bit, chiave client solo nel TEE, chiave server solo in S.

use std::sync::mpsc::channel;
use std::time::Instant;

use rayon::prelude::*;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};
use tfhe::{boolean, shortint};
use zeroize::Zeroizing;

use transieve::cipher::bfv::pasta::PASTA3;
use transieve::cipher::boolean::Cipher;
use transieve::cipher::shortint::{CipherShortint, ShortintKeys};
use transieve::cipher::CipherSpec;

use crate::attest::MockAttestation;
use crate::bloom::HashFamilies;
use crate::net::{recv, send, ToServer, ToTtp};
use crate::ot::ot_phase4;
use crate::psi::{
    comm_cost, intersections, ot_context, run_data_owner, run_e2e_pasta, run_ttp, validate,
    CommInput, DataOwnerInput, Do1Role, E2eConfig, E2eResult, E2eTimings,
};
use crate::sig::{Ed25519Signer, Ed25519Verifier, Signer, Verifier};
use crate::sim::stream_key_bits;
use crate::tee::{open_tokens, Tee, TeeBackend};
use crate::ttp::{eval_msg, t_msg, Ttp};
use crate::types::{fresh_sid, Sid};
use crate::{Error, Result};

/// Esegue il protocollo con il cifrario scelto. `force_degree` vale solo per
/// BFV; i backend TFHE usano i parametri di default di `tfhe`/Transieve.
pub fn run_e2e_cipher(
    spec: CipherSpec,
    force_degree: Option<usize>,
    cfg: &E2eConfig,
    inputs: Vec<DataOwnerInput>,
) -> Result<E2eResult> {
    match spec {
        CipherSpec::Bfv(c) if c.slug() == "pasta-bfv" => {
            run_e2e_pasta(PASTA3, force_degree, cfg, inputs)
        }
        CipherSpec::Bfv(c) => Err(Error::Invalid(format!("{} is not implemented", c.name()))),
        CipherSpec::Boolean(c) => run_gates(&BooleanBackend(c), spec, cfg, inputs),
        CipherSpec::Shortint(c) => run_gates(&ShortintBackend(c), spec, cfg, inputs),
    }
}

/// Backend a porte: un ciphertext per bit.
trait GateBackend: Sync {
    type Ct: Clone + Send + Sync;
    type Server: Send + Sync;
    type Secret: TeeBackend<Ct = Self::Ct>;

    fn keygen(&self) -> (Self::Secret, Self::Server);
    /// Eseguita nel TEE, unico detentore della chiave client.
    fn encrypt_key(secret: &Self::Secret, key: &[bool]) -> Vec<Self::Ct>;
    fn transcipher(&self, server: &Self::Server, key: &[Self::Ct], cipher: &[bool]) -> Vec<Self::Ct>;
    fn and(server: &Self::Server, a: &Self::Ct, b: &Self::Ct) -> Self::Ct;
    fn serialized_len(ct: &Self::Ct) -> Result<usize>;
}

/// SHAKE256 sulla sequenza ordinata dei ciphertext serializzati.
fn fingerprint<T>(cts: &[T], bytes: impl Fn(&T) -> bincode::Result<Vec<u8>>) -> Result<Vec<u8>> {
    let mut h = Shake256::default();
    h.update(b"PSI-PMI/Eval/ct-fingerprint-tfhe/v1");
    h.update(&(cts.len() as u64).to_le_bytes());
    for ct in cts {
        let b = bytes(ct).map_err(|e| Error::Fhe(e.to_string()))?;
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(&b);
    }
    let mut out = vec![0u8; 32];
    h.finalize_xof().read(&mut out);
    Ok(out)
}

fn expect_bits(got: usize, n_bits: usize) -> Result<()> {
    if got != n_bits {
        return Err(Error::TeeAbort(format!("expected {n_bits} ciphertext bits, got {got}")));
    }
    Ok(())
}

fn ser_len(r: bincode::Result<Vec<u8>>) -> Result<usize> {
    r.map(|v| v.len()).map_err(|e| Error::Fhe(e.to_string()))
}

// --- TFHE boolean -----------------------------------------------------------

struct BooleanBackend(Cipher);
struct BooleanSecret(boolean::client_key::ClientKey);

impl TeeBackend for BooleanSecret {
    type Ct = boolean::ciphertext::Ciphertext;
    fn fingerprint(&self, e_b: &[Self::Ct]) -> Result<Vec<u8>> {
        fingerprint(e_b, |c| bincode::serialize(c))
    }
    fn decrypt(&self, e_b: &[Self::Ct], n_bits: usize) -> Result<Vec<bool>> {
        expect_bits(e_b.len(), n_bits)?;
        Ok(e_b.iter().map(|c| self.0.decrypt(c)).collect())
    }
}

impl GateBackend for BooleanBackend {
    type Ct = boolean::ciphertext::Ciphertext;
    type Server = boolean::server_key::ServerKey;
    type Secret = BooleanSecret;

    fn keygen(&self) -> (BooleanSecret, Self::Server) {
        let (ck, sk) = boolean::gen_keys();
        (BooleanSecret(ck), sk)
    }
    fn encrypt_key(secret: &BooleanSecret, key: &[bool]) -> Vec<Self::Ct> {
        key.iter().map(|&b| secret.0.encrypt(b)).collect()
    }
    fn transcipher(&self, sk: &Self::Server, key: &[Self::Ct], cipher: &[bool]) -> Vec<Self::Ct> {
        self.0.decrypt_homomorphic(sk, key, cipher)
    }
    fn and(sk: &Self::Server, a: &Self::Ct, b: &Self::Ct) -> Self::Ct {
        use boolean::server_key::BinaryBooleanGates;
        sk.and(a, b)
    }
    fn serialized_len(ct: &Self::Ct) -> Result<usize> {
        ser_len(bincode::serialize(ct))
    }
}

// --- TFHE shortint ----------------------------------------------------------

struct ShortintBackend(CipherShortint);
struct ShortintSecret(shortint::ClientKey);

impl TeeBackend for ShortintSecret {
    type Ct = shortint::Ciphertext;
    fn fingerprint(&self, e_b: &[Self::Ct]) -> Result<Vec<u8>> {
        fingerprint(e_b, |c| bincode::serialize(c))
    }
    fn decrypt(&self, e_b: &[Self::Ct], n_bits: usize) -> Result<Vec<bool>> {
        expect_bits(e_b.len(), n_bits)?;
        e_b.iter()
            .map(|c| match self.0.decrypt(c) {
                v @ 0..=1 => Ok(v == 1),
                _ => Err(Error::TeeAbort("non-boolean plaintext".into())),
            })
            .collect()
    }
}

impl GateBackend for ShortintBackend {
    type Ct = shortint::Ciphertext;
    type Server = ShortintKeys;
    type Secret = ShortintSecret;

    fn keygen(&self) -> (ShortintSecret, ShortintKeys) {
        let parameters = self.0.parameters();
        let (ck, server_key) = shortint::gen_keys(parameters);
        let xor_lut = server_key.generate_lookup_table(|x| x & 1);
        // Transieve vuole un `ShortintKeys` intero: a S si da' una chiave
        // client NUOVA e scorrelata, inutile per decifrare.
        let server = ShortintKeys {
            client_key: shortint::ClientKey::new(parameters),
            server_key,
            xor_lut,
            parameters,
        };
        (ShortintSecret(ck), server)
    }
    fn encrypt_key(secret: &ShortintSecret, key: &[bool]) -> Vec<Self::Ct> {
        key.iter().map(|&b| secret.0.encrypt(b as u64)).collect()
    }
    fn transcipher(&self, keys: &ShortintKeys, key: &[Self::Ct], cipher: &[bool]) -> Vec<Self::Ct> {
        self.0.decrypt_homomorphic_timed(keys, key, cipher).0
    }
    fn and(keys: &ShortintKeys, a: &Self::Ct, b: &Self::Ct) -> Self::Ct {
        keys.server_key.bitand(a, b)
    }
    fn serialized_len(ct: &Self::Ct) -> Result<usize> {
        ser_len(bincode::serialize(ct))
    }
}

// --- Orchestrazione ---------------------------------------------------------

fn pack(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0, |acc, (i, &b)| acc | ((b as u8) << i)))
        .collect()
}

fn unpack(bytes: &[u8], n: usize) -> Vec<bool> {
    (0..n).map(|i| (bytes[i / 8] >> (i % 8)) & 1 == 1).collect()
}

fn run_gates<G: GateBackend>(
    backend: &G,
    spec: CipherSpec,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResult> {
    validate(cfg, &do_inputs)?;
    let (n, u, n_bits) = (do_inputs.len(), cfg.u, cfg.n_bits);
    let key_bits = spec.key_bits();
    let t_run = Instant::now();
    eprintln!("[psi] === E2E start === {} ({}) n={n} U={u} n_bits={n_bits}", spec.name(), spec.backend());

    let hashes = HashFamilies::new(cfg.seeds.clone(), cfg.hash_k);
    let sid: Sid = fresh_sid();
    let ttp = Ttp::new();
    let ttp_vk = ttp.signer.verifying_key_bytes();
    let s1 = Ed25519Signer::generate();
    let s1_vk = s1.verifying_key_bytes();
    let verifier = |vk: &[u8]| {
        Ed25519Verifier::from_bytes(vk).ok_or_else(|| Error::Crypto("bad verifying key".into()))
    };
    let attestation = MockAttestation::new();
    let inputs = &do_inputs;
    let hashes_ref = &hashes;
    let encrypt = |party: usize, family: usize, bits: &[u8]| {
        let key = Zeroizing::new(stream_key_bits(&inputs[party].k_sym, &sid, party, family, key_bits));
        let plain: Vec<bool> = bits.iter().map(|&b| b == 1).collect();
        pack(&spec.encrypt_stream(&key, &plain))
    };
    let encrypt_ref = &encrypt;

    std::thread::scope(|scope| -> Result<E2eResult> {
        let (server_tx, server_rx) = channel::<ToServer>();
        let (ttp_tx, ttp_rx) = channel::<ToTtp>();
        let (quote_tx, quote_rx) = channel::<Vec<u8>>();
        let mut to_do = Vec::with_capacity(n);
        let mut do1 = Some(Do1Role {
            quote_rx,
            attestation: &attestation,
            ttp_vk: ttp_vk.clone(),
            s1_vk: s1_vk.clone(),
        });
        let mut owners = Vec::with_capacity(n);
        for (party, input) in inputs.iter().enumerate() {
            let (pk0_tx, pk0_rx) = channel();
            to_do.push(pk0_tx);
            let (to_ttp, to_server, role) = (ttp_tx.clone(), server_tx.clone(), do1.take());
            owners.push(scope.spawn(move || {
                run_data_owner(
                    party, input, sid, hashes_ref, n_bits, encrypt_ref,
                    to_ttp, pk0_rx, to_server, role,
                )
            }));
        }
        drop(ttp_tx);
        let ttp_thread = {
            let to_server = server_tx.clone();
            scope.spawn(move || run_ttp(ttp, sid, u, ttp_rx, to_do, to_server))
        };
        drop(server_tx);

        let t0 = Instant::now();
        let (secret, server) = backend.keygen();
        let t_setup = t0.elapsed().as_secs_f64();
        eprintln!("[psi] [fhe setup]   keygen: {t_setup:.3} s");

        let mut tee = Tee::with_backend(
            secret,
            Box::new(verifier(&ttp_vk)?) as Box<dyn Verifier>,
            Box::new(verifier(&s1_vk)?),
        );
        send(&quote_tx, tee.quote(&attestation, &sid))?;

        let mut keys: Vec<Option<Zeroizing<Vec<u8>>>> = (0..n).map(|_| None).collect();
        let mut ts: Vec<_> = (0..n).map(|_| None).collect();
        let mut transfers: Vec<_> = (0..n).map(|_| None).collect();
        let (mut sigma, mut host) = (None, None);
        let (mut t_sim_enc, mut t_ot, mut m_sigma_len) = (0.0f64, 0.0f64, 0usize);
        while sigma.is_none() || host.is_none()
            || (0..n).any(|p| keys[p].is_none() || ts[p].is_none() || transfers[p].is_none())
        {
            match recv(&server_rx)? {
                ToServer::Key { party, k_sym } => keys[party] = Some(k_sym),
                ToServer::SignedT { party, t, sig } => ts[party] = Some((t, sig)),
                ToServer::Sigma { sigma: s, sig } => sigma = Some((s, sig)),
                ToServer::HostInput(h) => host = Some(h),
                ToServer::Transfer { party, cts, sim_enc_s, ot_s } => {
                    t_sim_enc = t_sim_enc.max(sim_enc_s);
                    t_ot = t_ot.max(ot_s);
                    m_sigma_len = cts.first().map_or(0, |c| c.ct.len());
                    transfers[party] = Some(cts);
                }
            }
        }
        for h in owners.into_iter().chain([ttp_thread]) {
            h.join().map_err(|_| Error::Protocol("party thread panicked".into()))??;
        }

        let host = host.ok_or_else(|| Error::Protocol("no host input".into()))?;
        let d1_bytes: usize = host.d1_prime.iter().map(Vec::len).sum::<usize>() + 32;
        let (sigma, sigma_sig) = sigma.ok_or_else(|| Error::Protocol("no sigma".into()))?;
        tee.submit_host_input(host)?;
        tee.register_sigma(&sid, sigma, &sigma_sig)?; // sigma verificato prima dell'uso

        // S: verifica T e recupera m_sigma; TEE: cifra la chiave di sessione.
        let ttp_verifier = verifier(&ttp_vk)?;
        let mut jobs = Vec::with_capacity(n);
        let (mut t_pack_key, mut t_phase4) = (0.0f64, 0.0f64);
        for party in 0..n {
            let missing = || Error::Protocol("missing message".into());
            let (t, sig) = ts[party].take().ok_or_else(missing)?;
            if !ttp_verifier.verify(&t_msg(&sid, party, &t), &sig) {
                return Err(Error::Crypto(format!("bad TTP signature on T for DO_{}", party + 1)));
            }
            let t0 = Instant::now();
            let cts = transfers[party].take().ok_or_else(missing)?;
            let (j, m) = ot_phase4(&t, &cts, &ot_context(&sid, party))?;
            t_phase4 = t_phase4.max(t0.elapsed().as_secs_f64());
            if j != sigma || m.len() != n_bits.div_ceil(8) {
                return Err(Error::Protocol("OT output does not match sigma or size".into()));
            }
            let t0 = Instant::now();
            let k = keys[party].take().ok_or_else(missing)?;
            let bits = Zeroizing::new(stream_key_bits(&k, &sid, party, sigma, key_bits));
            let enc_key = G::encrypt_key(tee.backend(), &bits);
            t_pack_key += t0.elapsed().as_secs_f64();
            jobs.push((enc_key, unpack(&m, n_bits)));
        }
        let key_bytes = jobs[0].0.iter().map(G::serialized_len).sum::<Result<usize>>()?;

        let t0 = Instant::now();
        let e_a: Vec<Vec<G::Ct>> = jobs
            .par_iter()
            .map(|(key, cipher)| backend.transcipher(&server, key, cipher))
            .collect();
        let t_transcipher = t0.elapsed().as_secs_f64();
        eprintln!("[psi] [transcipher] {n} parties x {n_bits} bits: {t_transcipher:.3} s");
        if e_a.iter().any(|v| v.len() != n_bits) {
            return Err(Error::Fhe("transcipher returned a wrong number of bits".into()));
        }

        let t0 = Instant::now();
        let e_b: Vec<G::Ct> = (0..n_bits)
            .into_par_iter()
            .map(|i| {
                e_a[1..].iter().fold(e_a[0][i].clone(), |acc, a| G::and(&server, &acc, &a[i]))
            })
            .collect();
        let t_eval_and = t0.elapsed().as_secs_f64();
        eprintln!("[psi] [eval_and]    {n_bits} bits: {t_eval_and:.3} s");

        let t0 = Instant::now();
        let sig_eval = s1.sign(&eval_msg(&sid, &tee.backend().fingerprint(&e_b)?));
        let sealed = tee.process_eval(&sid, &e_b, &sig_eval)?;
        let t_tee = t0.elapsed().as_secs_f64();

        let tokens = open_tokens(&inputs[0].k_sym, &sid, &sealed)?;
        if tokens.len() != inputs[0].elements.len() {
            return Err(Error::Protocol("token count mismatch".into()));
        }
        let out: Vec<(Vec<u8>, [u8; 32])> =
            inputs[0].elements.iter().cloned().zip(tokens).collect();
        let (expected, found, false_positives, false_negatives) = intersections(inputs, &out);

        let ct_size_bytes = e_b.iter().map(G::serialized_len).sum::<Result<usize>>()?;
        let block_bits = spec.block_bits();
        let comm = comm_cost(CommInput {
            n, u,
            num_blocks: n_bits.div_ceil(block_bits),
            block_size: block_bits.div_ceil(8),
            m_sigma_len,
            message_len: n_bits.div_ceil(8),
            ct_size_bytes, key_bytes, d1_bytes, sealed_len: sealed.len(),
        });
        let total_s = t_run.elapsed().as_secs_f64();
        eprintln!("[psi] === E2E done in {total_s:.3} s | sigma={sigma} | FP={false_positives} | FN={false_negatives} ===");
        Ok(E2eResult {
            sid,
            sigma,
            do1_out: out,
            expected_intersection: expected,
            found_intersection: found,
            false_positives,
            false_negatives,
            timings: E2eTimings {
                fhe_setup_s: t_setup,
                pack_key_s: t_pack_key,
                sim_enc_s: t_sim_enc,
                ot_s: t_ot + t_phase4,
                transcipher_s: t_transcipher,
                eval_and_s: t_eval_and,
                tee_s: t_tee,
                total_s,
            },
            comm,
        })
    })
}

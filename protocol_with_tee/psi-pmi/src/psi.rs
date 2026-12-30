//! Orchestrazione end-to-end — multi-block, parti su thread separati.
//!
//! Fasi sovrapposte: mentre S/TEE genera il contesto FHE, i DO eseguono SIM
//! enc e OT col TTP; poi S transcifra ogni DO appena ne riceve i messaggi.

use std::collections::HashSet;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Instant;

use rand::Rng;
use rayon::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::attest::{report_data, Attestation, MockAttestation};
use crate::bloom::{BloomFilter, HashFamilies};
use crate::net::{recv, send, ToServer, ToTtp};
use crate::ot::{ot_phase1, ot_phase2_with_sigma, ot_phase3, ot_phase4, OtCiphertext};
use crate::pasta_fhe::{ct_fingerprint_multi, PastaFhe, TransievePasta};
use crate::sig::{Ed25519Signer, Ed25519Verifier, Signer, Verifier};
use crate::sim::{d1_key, enc_with_nonce, pasta_nonce, pasta_sim};
use crate::tee::{open_tokens, Tee1Pasta, TeeHostInputPasta};
use crate::ttp::{eval_msg, sigma_msg, t_msg, Ttp};
use crate::types::{fresh_sid, Sid};
use crate::{Error, Result};

use curve25519_dalek::ristretto::RistrettoPoint;
use fhe::bfv::Ciphertext;
use fhe_traits::Serialize as FheSerialize;
use transieve::cipher::bfv::pasta::{PastaBfv, PastaParams};

pub struct DataOwnerInput {
    pub elements: Vec<Vec<u8>>,
    pub k_sym: Vec<u8>,
}

impl Drop for DataOwnerInput {
    fn drop(&mut self) {
        self.k_sym.zeroize();
        for e in &mut self.elements { e.zeroize(); }
    }
}

pub struct E2eConfig {
    pub u: usize,
    pub n_bits: usize,
    pub hash_k: usize,
    pub seeds: Vec<[u8; 32]>,
}

#[derive(Default, Clone)]
/// Con le fasi sovrapposte `total_s` e' minore o uguale alla somma delle voci.
pub struct E2eTimings {
    pub fhe_setup_s: f64,
    pub pack_key_s: f64,
    pub sim_enc_s: f64,
    pub ot_s: f64,
    pub transcipher_s: f64,
    pub eval_and_s: f64,
    pub tee_s: f64,
    pub total_s: f64,
}

#[derive(Default, Clone)]
pub struct E2eCommCost {
    pub num_blocks: usize,
    pub block_size_bytes: usize,
    pub ct_size_bytes: usize,
    pub m_sigma_len: usize,
    pub do_to_ttp_bytes_per_party: usize,
    pub ttp_to_do_bytes_per_party: usize,
    pub ttp_to_s_bytes_per_party: usize,
    pub do_to_s_bytes_per_party: usize,
    pub s_to_s1_bytes_per_party: usize,
    pub s1_to_tee_bytes: usize,
    /// Chiave PASTA del DO cifrata sotto FHE (TEE -> S).
    pub fhe_key_bytes_per_party: usize,
    /// D1' + chiave di DO_1 (DO_1 -> TEE).
    pub do1_to_tee_bytes: usize,
    /// Token cifrati (TEE -> DO_1).
    pub tee_to_do1_bytes: usize,
    pub total_bytes: usize,
}

pub struct E2eResult {
    pub sid: Sid,
    pub sigma: usize,
    pub do1_out: Vec<(Vec<u8>, [u8; 32])>,
    pub expected_intersection: Vec<Vec<u8>>,
    pub found_intersection: Vec<Vec<u8>>,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub timings: E2eTimings,
    pub comm: E2eCommCost,
}

// -------------------------------------------------------------------------
// Parametri e validazione
// -------------------------------------------------------------------------

pub(crate) fn validate(cfg: &E2eConfig, inputs: &[DataOwnerInput]) -> Result<()> {
    let bad = |m: &str| Err(Error::Invalid(m.into()));
    if inputs.len() < 2 { return bad("at least 2 data owners are required"); }
    if cfg.u == 0 || cfg.u != cfg.seeds.len() { return bad("u must be >= 1 and equal seeds.len()"); }
    if cfg.hash_k == 0 { return bad("hash_k must be >= 1"); }
    if cfg.n_bits == 0 { return bad("n_bits must be >= 1"); }
    if inputs.iter().any(|d| d.k_sym.len() != 32) { return bad("k_sym must be 32 bytes"); }
    Ok(())
}

pub(crate) fn ot_context(sid: &Sid, party: usize) -> Vec<u8> {
    [sid.as_slice(), &(party as u64).to_le_bytes()].concat()
}

// -------------------------------------------------------------------------
// Ruolo: TTP
// -------------------------------------------------------------------------

pub(crate) fn run_ttp(
    ttp: Ttp,
    sid: Sid,
    u: usize,
    rx: Receiver<ToTtp>,
    to_do: Vec<Sender<Vec<u8>>>,
    to_server: Sender<ToServer>,
) -> Result<()> {
    let mut rng = rand::thread_rng();
    let sigma = rng.gen_range(0..u);
    let sig = ttp.signer.sign(&sigma_msg(&sid, sigma));
    send(&to_server, ToServer::Sigma { sigma, sig })?;

    let mut served = vec![false; to_do.len()];
    for _ in 0..to_do.len() {
        let msg = recv(&rx)?;
        let party = msg.party;
        if served.get(party) != Some(&false) {
            return Err(Error::Protocol("unknown or duplicate party".into()));
        }
        served[party] = true;
        let out = ot_phase2_with_sigma(u, &msg.phase1, sigma, &mut rng)?;
        let sig = ttp.signer.sign(&t_msg(&sid, party, &out.t));
        send(&to_server, ToServer::SignedT { party, t: out.t, sig })?;
        send(&to_do[party], out.pk0_bytes)?;
    }
    Ok(())
}

// -------------------------------------------------------------------------
// Ruolo: Data Owner
// -------------------------------------------------------------------------

/// Cosa serve a DO_1 per consegnare il proprio input al TEE.
pub(crate) struct Do1Role<'a> {
    pub(crate) quote_rx: Receiver<Vec<u8>>,
    pub(crate) attestation: &'a dyn Attestation,
    pub(crate) ttp_vk: Vec<u8>,
    pub(crate) s1_vk: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_data_owner(
    party: usize,
    input: &DataOwnerInput,
    sid: Sid,
    hashes: &HashFamilies,
    n_bits: usize,
    // (parte, famiglia, bit del filtro) -> cifrato simmetrico.
    encrypt: &(dyn Fn(usize, usize, &[u8]) -> Vec<u8> + Sync),
    to_ttp: Sender<ToTtp>,
    from_ttp: Receiver<Vec<u8>>,
    to_server: Sender<ToServer>,
    do1: Option<Do1Role<'_>>,
) -> Result<()> {
    send(&to_server, ToServer::Key { party, k_sym: Zeroizing::new(input.k_sym.clone()) })?;

    let t0 = Instant::now();
    let u = hashes.len();
    let (state, phase1) = ot_phase1(u, &mut rand::thread_rng());
    send(&to_ttp, ToTtp { party, phase1 })?;
    let mut ot_s = t0.elapsed().as_secs_f64();

    // u filtri cifrati, ciascuno = num_blocks blocchi concatenati.
    let t0 = Instant::now();
    let messages: Vec<Vec<u8>> = (0..u)
        .into_par_iter()
        .map(|hu| {
            let mut bloom = BloomFilter::new(n_bits);
            for x in &input.elements {
                bloom.insert(x, hashes.get(hu));
            }
            let mut bits = bloom.to_bit_slots();
            let ct = encrypt(party, hu, &bits);
            bits.zeroize();
            ct
        })
        .collect();
    let sim_enc_s = t0.elapsed().as_secs_f64();

    let pk0 = recv(&from_ttp)?;
    let t0 = Instant::now();
    let cts = ot_phase3(&state, &pk0, &messages, &ot_context(&sid, party))?;
    ot_s += t0.elapsed().as_secs_f64();
    send(&to_server, ToServer::Transfer { party, cts, sim_enc_s, ot_s })?;

    if let Some(role) = do1 {
        let quote = recv(&role.quote_rx)?;
        if !role.attestation.verify(&report_data(&sid, &role.ttp_vk, &role.s1_vk), &quote) {
            return Err(Error::TeeAbort("attestation failed".into()));
        }
        let key = d1_key(&input.k_sym);
        send(&to_server, ToServer::HostInput(TeeHostInputPasta {
            sid,
            n_bits,
            d1_prime: input.elements.iter().map(|x| enc_with_nonce(&key, x)).collect(),
            hashes: hashes.clone(),
            k_sym: input.k_sym.clone(),
        }))?;
    }
    Ok(())
}

// -------------------------------------------------------------------------
// Ruolo: S (lavoro FHE per un DO)
// -------------------------------------------------------------------------

struct PartyResult {
    party: usize,
    cts: Vec<Ciphertext>,
    pack_key_s: f64,
    key_bytes: usize,
    phase4_s: f64,
    started: Instant,
    finished: Instant,
}

struct Job {
    party: usize,
    k_sym: Zeroizing<Vec<u8>>,
    t: RistrettoPoint,
    t_sig: Vec<u8>,
    cts: Vec<OtCiphertext>,
}

fn run_party_job(
    job: Job,
    sid: Sid,
    sigma_family: usize,
    num_blocks: usize,
    fhe: &TransievePasta,
    ctx: &PastaBfv,
    ttp_vk: &[u8],
) -> Result<PartyResult> {
    let party = job.party;
    let verifier = Ed25519Verifier::from_bytes(ttp_vk)
        .ok_or_else(|| Error::Crypto("bad TTP verifying key".into()))?;
    if !verifier.verify(&t_msg(&sid, party, &job.t), &job.t_sig) {
        return Err(Error::Crypto(format!("bad TTP signature on T for DO_{}", party + 1)));
    }

    let t0 = Instant::now();
    let key_ct = fhe.pack_key(ctx, &job.k_sym)?;
    let pack_key_s = t0.elapsed().as_secs_f64();
    let key_bytes = key_ct.to_bytes().len();

    let t0 = Instant::now();
    let (j, m) = ot_phase4(&job.t, &job.cts, &ot_context(&sid, party))?;
    let phase4_s = t0.elapsed().as_secs_f64();
    let block_size = fhe.params.t * 8;
    if j != sigma_family || m.len() != num_blocks * block_size {
        return Err(Error::Protocol("OT output does not match sigma or size".into()));
    }

    let started = Instant::now();
    let nonce = pasta_nonce(&sid, party, j);
    let lanes = ctx.lanes();
    let cts = (0..num_blocks.div_ceil(lanes))
        .into_par_iter()
        .map(|g| {
            let blocks = g * lanes..((g + 1) * lanes).min(num_blocks);
            let words: Vec<Vec<u64>> = blocks
                .clone()
                .map(|b| pasta_sim::bytes_to_words(&m[b * block_size..(b + 1) * block_size]))
                .collect();
            let ids: Vec<u64> = blocks.map(|b| b as u64).collect();
            fhe.transcipher(ctx, &key_ct, nonce, &ids, &words)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let finished = Instant::now();
    eprintln!(
        "[psi] [transcipher] DO_{} ({} blocks): {:.3} s",
        party + 1, num_blocks, (finished - started).as_secs_f64()
    );
    Ok(PartyResult { party, cts, pack_key_s, key_bytes, phase4_s, started, finished })
}

// -------------------------------------------------------------------------
// Verifica e costi, comuni a tutti i backend
// -------------------------------------------------------------------------

type Outcome = (Vec<Vec<u8>>, Vec<Vec<u8>>, usize, usize);

/// Solo simulazione: confronta l'output con gli insiemi in chiaro.
/// Restituisce (attesa, trovata, falsi positivi, falsi negativi).
pub(crate) fn intersections(inputs: &[DataOwnerInput], out: &[(Vec<u8>, [u8; 32])]) -> Outcome {
    let all_sets: Vec<HashSet<&Vec<u8>>> =
        inputs.iter().map(|d| d.elements.iter().collect()).collect();
    let expected: Vec<Vec<u8>> = inputs[0]
        .elements
        .iter()
        .filter(|x| all_sets.iter().all(|s| s.contains(x)))
        .cloned()
        .collect();
    let found: Vec<Vec<u8>> = out
        .iter()
        .filter(|(_, tok)| *tok != [0u8; 32])
        .map(|(x, _)| x.clone())
        .collect();
    let e: HashSet<&Vec<u8>> = expected.iter().collect();
    let f: HashSet<&Vec<u8>> = found.iter().collect();
    let (fp, fneg) = (f.difference(&e).count(), e.difference(&f).count());
    (expected, found, fp, fneg)
}

pub(crate) struct CommInput {
    pub n: usize,
    pub u: usize,
    pub num_blocks: usize,
    pub block_size: usize,
    pub m_sigma_len: usize,
    pub message_len: usize,
    pub ct_size_bytes: usize,
    pub key_bytes: usize,
    pub d1_bytes: usize,
    pub sealed_len: usize,
}

/// Costi di comunicazione (chiavi di valutazione escluse).
pub(crate) fn comm_cost(c: CommInput) -> E2eCommCost {
    let do_to_ttp = (c.u - 1) * 32 + 32;
    let ttp_to_do = 32;
    let ttp_to_s = 32 + 64; // T + firma
    let do_to_s = c.u * (c.message_len + crate::ot::TAG_BITS / 8);
    let total_bytes = c.n * (do_to_ttp + ttp_to_do + ttp_to_s + do_to_s + 32 + c.key_bytes)
        + (8 + 64) // sigma firmato
        + c.ct_size_bytes // S -> S1
        + c.ct_size_bytes + 64 // S1 -> TEE
        + c.d1_bytes
        + c.sealed_len;
    E2eCommCost {
        num_blocks: c.num_blocks,
        block_size_bytes: c.block_size,
        ct_size_bytes: c.ct_size_bytes,
        m_sigma_len: c.m_sigma_len,
        do_to_ttp_bytes_per_party: do_to_ttp,
        ttp_to_do_bytes_per_party: ttp_to_do,
        ttp_to_s_bytes_per_party: ttp_to_s,
        do_to_s_bytes_per_party: do_to_s,
        s_to_s1_bytes_per_party: c.ct_size_bytes,
        s1_to_tee_bytes: c.ct_size_bytes + 64,
        fhe_key_bytes_per_party: c.key_bytes,
        do1_to_tee_bytes: c.d1_bytes,
        tee_to_do1_bytes: c.sealed_len,
        total_bytes,
    }
}

// -------------------------------------------------------------------------
// Orchestrazione
// -------------------------------------------------------------------------

pub fn run_e2e_pasta(
    params: PastaParams,
    force_degree: Option<usize>,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResult> {
    validate(cfg, &do_inputs)?;
    let n = do_inputs.len();
    let u = cfg.u;
    let num_blocks = cfg.n_bits.div_ceil(params.t);
    let block_size = params.t * 8;

    let t_run = Instant::now();
    eprintln!(
        "[psi] === E2E start === n={n} U={u} n_bits={} ({num_blocks} blocks) hash_k={} degree={force_degree:?}",
        cfg.n_bits, cfg.hash_k
    );
    if let Some(d) = force_degree {
        eprintln!("[psi] WARNING: forced degree {d} is INSECURE (benchmark only)");
    }

    let hashes = HashFamilies::new(cfg.seeds.clone(), cfg.hash_k);
    let sid = fresh_sid();
    let ttp = Ttp::new();
    let ttp_vk = ttp.signer.verifying_key_bytes();
    let s1 = Ed25519Signer::generate();
    let s1_vk = s1.verifying_key_bytes();
    let verifier = |vk: &[u8]| {
        Ed25519Verifier::from_bytes(vk)
            .map(|v| Box::new(v) as Box<dyn Verifier>)
            .ok_or_else(|| Error::Crypto("bad verifying key".into()))
    };
    let attestation = MockAttestation::new();
    let sop_levels = n.next_power_of_two().trailing_zeros() as usize;
    let fhe = TransievePasta { params, force_degree };
    let inputs = &do_inputs;
    let hashes_ref = &hashes;
    let encrypt = |party: usize, family: usize, bits: &[u8]| {
        let nonce = pasta_nonce(&sid, party, family);
        pasta_sim::enc_blocks(bits, &inputs[party].k_sym, nonce, params).concat()
    };
    let encrypt_ref = &encrypt;

    std::thread::scope(|scope| -> Result<E2eResult> {
        // I canali vivono in questa closure: se S fallisce vengono chiusi e
        // gli altri thread terminano con un errore invece di bloccarsi.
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
                    party, input, sid, hashes_ref, cfg.n_bits, encrypt_ref,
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

        // --- S / TEE -------------------------------------------------------
        let t0 = Instant::now();
        let ctx = fhe.setup(sop_levels)?;
        let t_fhe_setup = t0.elapsed().as_secs_f64();
        eprintln!("[psi] [fhe setup]   sop_levels={sop_levels}: {t_fhe_setup:.3} s");

        let mut tee = Tee1Pasta::new(ctx, fhe.clone(), verifier(&ttp_vk)?, verifier(&s1_vk)?);
        send(&quote_tx, tee.quote(&attestation, &sid))?;

        let (fhe_ref, ctx_ref) = (tee.fhe(), tee.ctx());
        let ttp_vk_ref = ttp_vk.as_slice();
        let (result_tx, result_rx) = channel::<Result<PartyResult>>();

        let mut keys: Vec<Option<Zeroizing<Vec<u8>>>> = (0..n).map(|_| None).collect();
        let mut ts: Vec<Option<(RistrettoPoint, Vec<u8>)>> = (0..n).map(|_| None).collect();
        let mut transfers: Vec<Option<Vec<OtCiphertext>>> = (0..n).map(|_| None).collect();
        let mut sigma: Option<(usize, Vec<u8>)> = None;
        let mut host_input: Option<TeeHostInputPasta> = None;
        let (mut t_sim_enc, mut t_ot_do, mut m_sigma_len) = (0.0f64, 0.0f64, 0usize);

        // `in_place_scope`: il ciclo di ricezione resta fuori dal pool rayon,
        // quindi non puo' bloccare i worker usati dai thread dei DO.
        rayon::in_place_scope(|pool| -> Result<()> {
            let mut started = vec![false; n];
            while started.iter().any(|s| !s) || host_input.is_none() || sigma.is_none() {
                match recv(&server_rx)? {
                    ToServer::Key { party, k_sym } => keys[party] = Some(k_sym),
                    ToServer::SignedT { party, t, sig } => ts[party] = Some((t, sig)),
                    ToServer::Sigma { sigma: s, sig } => sigma = Some((s, sig)),
                    ToServer::HostInput(h) => host_input = Some(h),
                    ToServer::Transfer { party, cts, sim_enc_s, ot_s } => {
                        t_sim_enc = t_sim_enc.max(sim_enc_s);
                        t_ot_do = t_ot_do.max(ot_s);
                        m_sigma_len = cts.first().map_or(0, |c| c.ct.len());
                        transfers[party] = Some(cts);
                    }
                }
                let Some((s, _)) = sigma else { continue };
                for party in 0..n {
                    if started[party] || keys[party].is_none() || ts[party].is_none()
                        || transfers[party].is_none()
                    {
                        continue;
                    }
                    started[party] = true;
                    let (t, t_sig) = ts[party].take().unwrap();
                    let job = Job {
                        party,
                        k_sym: keys[party].take().unwrap(),
                        t,
                        t_sig,
                        cts: transfers[party].take().unwrap(),
                    };
                    let tx = result_tx.clone();
                    pool.spawn(move |_| {
                        let r = run_party_job(job, sid, s, num_blocks, fhe_ref, ctx_ref, ttp_vk_ref);
                        // Il receiver e' vivo fino alla fine dello scope.
                        let _ = tx.send(r);
                    });
                }
            }
            Ok(())
        })?;
        drop(result_tx);

        for h in owners.into_iter().chain([ttp_thread]) {
            h.join().map_err(|_| Error::Protocol("party thread panicked".into()))??;
        }

        let mut results = result_rx.iter().collect::<Result<Vec<_>>>()?;
        if results.len() != n {
            return Err(Error::Protocol("missing transcipher result".into()));
        }
        results.sort_by_key(|r| r.party);
        let first = results.iter().map(|r| r.started).min().unwrap();
        let last = results.iter().map(|r| r.finished).max().unwrap();
        let t_transcipher = (last - first).as_secs_f64();
        let t_pack_key: f64 = results.iter().map(|r| r.pack_key_s).sum();
        let t_ot = t_ot_do + results.iter().map(|r| r.phase4_s).fold(0.0, f64::max);
        let key_bytes = results[0].key_bytes;

        // AND per gruppo, in parallelo.
        let (fhe_ref, ctx_ref) = (tee.fhe(), tee.ctx());
        let t0 = Instant::now();
        let e_b: Vec<Ciphertext> = (0..results[0].cts.len())
            .into_par_iter()
            .map(|g| {
                let column: Vec<Ciphertext> = results.iter().map(|r| r.cts[g].clone()).collect();
                fhe_ref.eval_and_all(ctx_ref, &column, n)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let t_eval_and = t0.elapsed().as_secs_f64();
        eprintln!("[psi] [eval_and]    {} group(s): {t_eval_and:.3} s", e_b.len());

        // --- TEE -----------------------------------------------------------
        let host = host_input.ok_or_else(|| Error::Protocol("no host input".into()))?;
        let d1_bytes: usize = host.d1_prime.iter().map(Vec::len).sum::<usize>() + 32;
        let (sigma, sigma_sig) = sigma.ok_or_else(|| Error::Protocol("no sigma".into()))?;
        tee.submit_host_input(host)?;
        tee.register_sigma(&sid, sigma, &sigma_sig)?;

        let t0 = Instant::now();
        let sig_eval = s1.sign(&eval_msg(&sid, &ct_fingerprint_multi(&e_b)));
        let sealed = tee.process_eval(&sid, &e_b, &sig_eval)?;
        let t_tee = t0.elapsed().as_secs_f64();

        // --- DO_1 apre i token ---------------------------------------------
        let tokens = open_tokens(&inputs[0].k_sym, &sid, &sealed)?;
        if tokens.len() != inputs[0].elements.len() {
            return Err(Error::Protocol("token count mismatch".into()));
        }
        let out: Vec<(Vec<u8>, [u8; 32])> =
            inputs[0].elements.iter().cloned().zip(tokens).collect();

        let (expected, found, false_positives, false_negatives) = intersections(inputs, &out);

        // --- Costi di comunicazione (chiavi di valutazione escluse) --------
        let ct_size_bytes: usize = e_b.iter().map(|c| c.to_bytes().len()).sum();
        let comm = comm_cost(CommInput {
            n, u, num_blocks, block_size, m_sigma_len,
            message_len: num_blocks * block_size,
            ct_size_bytes, key_bytes, d1_bytes, sealed_len: sealed.len(),
        });

        let total_s = t_run.elapsed().as_secs_f64();
        eprintln!(
            "[psi] === E2E done in {total_s:.3} s | sigma={sigma} | |exp|={} | |found|={} | FP={false_positives} | FN={false_negatives} ===",
            expected.len(), found.len()
        );
        Ok(E2eResult {
            sid,
            sigma,
            do1_out: out,
            expected_intersection: expected,
            found_intersection: found,
            false_positives,
            false_negatives,
            timings: E2eTimings {
                fhe_setup_s: t_fhe_setup,
                pack_key_s: t_pack_key,
                sim_enc_s: t_sim_enc,
                ot_s: t_ot,
                transcipher_s: t_transcipher,
                eval_and_s: t_eval_and,
                tee_s: t_tee,
                total_s,
            },
            comm,
        })
    })
}

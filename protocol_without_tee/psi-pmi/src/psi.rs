//! End-to-end orchestration of Algorithm 2 (no TEE, simulated CMUX, multi-block).

use std::collections::HashSet;
use std::time::Instant;

use fhe::bfv::Ciphertext;
use fhe_traits::Serialize as FheSerialize;
use rayon::prelude::*;
use zeroize::Zeroize;

use crate::bloom::HashFamilies;
use crate::ot::{ot_phase1, ot_phase2, ot_phase2_with_sigma, ot_phase3, ot_phase4, TAG_BITS};
use crate::pasta_fhe::{is_128_bit_secure, PastaFhe, TransievePasta};
use crate::sig::{Ed25519Verifier, Signer, Verifier};
use crate::sim::{derive_nonce, pasta_sim, NonceDomain};
use crate::ttp::{sigma_msg, Ttp};
use crate::types::{fresh_sid, fresh_token, Sid};
use crate::{Error, Result};

use transieve::cipher::bfv::pasta::PastaParams;

// Input provided by a single data owner: elements and symmetric key
pub struct DataOwnerInput {
    pub elements: Vec<Vec<u8>>,
    pub k_sym: Vec<u8>,
}

// Securely zeroize sensitive material when the input is dropped
impl Drop for DataOwnerInput {
    fn drop(&mut self) {
        self.k_sym.zeroize();
        for e in &mut self.elements {
            e.zeroize();
        }
    }
}

// End-to-end run configuration
pub struct E2eConfig {
    pub u: usize,
    pub n_bits: usize,
    pub hash_k: usize,
    pub seeds: Vec<[u8; 32]>,
}

// Result of the end-to-end run, including timing metrics
pub struct E2eResultAlt {
    pub sid: Sid,
    pub sigma: usize,
    pub do1_out: Vec<(Vec<u8>, [u8; 32])>,
    pub expected_intersection: Vec<Vec<u8>>,
    pub found_intersection: Vec<Vec<u8>>,
    pub false_positives: usize,
    pub false_negatives: usize,
    // Multi-block info
    pub n_b_blocks: usize,
    pub n_a_blocks: usize,
    // Timings (s)
    pub total_s: f64,
    pub fhe_setup_s: f64,
    pub pack_key_s: f64,
    pub sim_enc_s: f64,
    pub ot_s: f64,
    pub transcipher_s: f64,
    pub eval_and_s: f64,
    pub cmux_sim_s: f64,
    // Communication (bytes), computed from the sizes of the messages exchanged
    pub ct_size_bytes: usize,
    pub comm_total_bytes: usize,
}

/// Minimum length of a data owner's symmetric key, in bytes.
pub const MIN_K_SYM_LEN: usize = 16;

/// Rejects configurations that would panic or silently give wrong results
/// (e.g. `hash_k == 0` puts every element in the intersection).
/// `n_bits` need not be a multiple of 8: that limit belongs to `BloomFilter` only.
pub fn validate(cfg: &E2eConfig, do_inputs: &[DataOwnerInput]) -> Result<()> {
    let bad = |m: &str| Err(Error::Invalid(m.into()));
    if do_inputs.len() < 2 {
        return bad("at least 2 data owners required");
    }
    if cfg.u == 0 || cfg.u != cfg.seeds.len() {
        return bad("u must be >= 1 and equal to seeds.len()");
    }
    if cfg.n_bits == 0 {
        return bad("n_bits must be >= 1");
    }
    if cfg.hash_k == 0 {
        return bad("hash_k must be >= 1");
    }
    if do_inputs.iter().any(|d| d.k_sym.len() < MIN_K_SYM_LEN) {
        return bad("k_sym too short");
    }
    let bits_per_idx = index_width(cfg.n_bits);
    do_inputs[0]
        .elements
        .len()
        .checked_mul(cfg.hash_k)
        .and_then(|v| v.checked_mul(bits_per_idx))
        .ok_or_else(|| Error::Invalid("index matrix size overflows usize".into()))?;
    Ok(())
}

// Bits needed to encode an index in 0..n_bits (at least 1), integer-only
fn index_width(n_bits: usize) -> usize {
    ((usize::BITS - n_bits.saturating_sub(1).leading_zeros()) as usize).max(1)
}

/// Runs the "Alternative" algorithm in multi-block mode: no TEE, S_1
/// performs the membership test via CMUX (simulated, see NOTES.md).
pub fn run_e2e_pasta_alt(
    params: PastaParams,
    force_degree: Option<usize>,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResultAlt> {
    run(params, force_degree, cfg, do_inputs, false)
}

/// Same protocol with a real homomorphic lookup: S_1 never decrypts, DO_1
/// decrypts only the m1*h result bits. The index matrix is one-hot, so it grows
/// with `n_bits` instead of `log2(n_bits)`.
pub fn run_e2e_pasta_cmux(
    params: PastaParams,
    force_degree: Option<usize>,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
) -> Result<E2eResultAlt> {
    run(params, force_degree, cfg, do_inputs, true)
}

fn run(
    params: PastaParams,
    force_degree: Option<usize>,
    cfg: &E2eConfig,
    do_inputs: Vec<DataOwnerInput>,
    cmux: bool,
) -> Result<E2eResultAlt> {
    validate(cfg, &do_inputs)?;
    let n = do_inputs.len();

    let t_run = Instant::now();
    let t = params.t;
    // Byte size of a single Pasta block (t words of 8 bytes each)
    let block_bytes = t * 8;
    let hashes = HashFamilies::new(cfg.seeds.clone(), cfg.hash_k);
    let sid = fresh_sid();
    let u = hashes.len();
    let h = cfg.hash_k;
    // DO_1's input is a set: drop duplicates, keeping first-occurrence order
    let mut seen: HashSet<&[u8]> = HashSet::new();
    let do1_elems: Vec<&[u8]> = do_inputs[0]
        .elements
        .iter()
        .map(Vec::as_slice)
        .filter(|x| seen.insert(*x))
        .collect();
    let m1 = do1_elems.len();
    // Number of bits needed to encode an index into the filter
    let bits_per_idx = index_width(cfg.n_bits);
    // Number of Pasta blocks needed to hold the whole filter
    let n_b = (cfg.n_bits + t - 1) / t;
    // One-hot rows are padded to whole Pasta blocks
    let idx_bits_total = if cmux {
        (m1 * h)
            .checked_mul(n_b * t)
            .ok_or_else(|| Error::Invalid("one-hot matrix overflows usize".into()))?
    } else {
        m1 * h * bits_per_idx
    };
    // Number of Pasta blocks needed to hold all index bits
    let n_a = (idx_bits_total + t - 1) / t;

    eprintln!(
        "[psi-alt] === E2E start (no TEE, multi-block) === n={} U={} n_bits={} hash_k={} set_size={}",
        n, u, cfg.n_bits, h, m1
    );
    eprintln!(
        "[psi-alt] multi-block: t={} n_bits={} -> n_b={} blocks; idx_bits={} -> n_a={} blocks",
        t, cfg.n_bits, n_b, idx_bits_total, n_a
    );

    // --- FHE setup ---
    // SOP depth: ceil(log2(n)) levels are needed for the n-way AND
    // In cmux mode the AND also takes a mask. The final product needs no extra level:
    // it is only decrypted, and decrypt_rows fails if noise corrupts it
    let factors = n + cmux as usize;
    let sop_levels = (factors as f64).log2().ceil() as usize;
    if let Some(d) = force_degree {
        if !is_128_bit_secure(params, d, sop_levels) {
            eprintln!("[psi-alt] WARNING: degree {d} is NOT 128-bit secure for this modulus chain; testing only");
        }
    }
    let fhe = TransievePasta { params, force_degree };
    let t_setup = Instant::now();
    let ctx = fhe.setup(sop_levels)?;
    let t_fhe_setup = t_setup.elapsed().as_secs_f64();
    eprintln!("[psi-alt] [fhe setup] {:.3} s", t_fhe_setup);

    // --- TTP + verifier ---
    let ttp = Ttp::new();
    let ttp_vk = ttp.signer.verifying_key_bytes();
    let ttp_verifier = Ed25519Verifier::from_bytes(&ttp_vk)
        .ok_or_else(|| Error::Crypto("bad TTP verifying key".into()))?;

    // --- pack_key ---
    // Each DO's symmetric key is packed into an FHE-encrypted key ciphertext
    let t0 = Instant::now();
    let per_do_keys: Vec<_> = do_inputs
        .par_iter()
        .map(|d| fhe.pack_key(&ctx, &d.k_sym))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let t_pack_key = t0.elapsed().as_secs_f64();
    eprintln!("[psi-alt] [pack_key] {:.3} ms", t_pack_key * 1e3);

    // --- SIM: multi-block filters + multi-block index matrix ---
    let t0 = Instant::now();
    // per_do_messages[a][hu] = Vec<blocks> (concatenated into a single OT message)
    let per_do_messages: Vec<Vec<Vec<u8>>> = do_inputs
        .par_iter()
        .map(|do_in| {
            (0..u)
                .into_par_iter()
                .map(|hu| {
                    // Build the Bloom filter bit vector for hash family `hu`
                    let mut bits = vec![0u8; cfg.n_bits];
                    for x in &do_in.elements {
                        for p in hashes.get(hu).positions(x, cfg.n_bits) {
                            bits[p] = 1;
                        }
                    }
                    let nonce = derive_nonce(&sid, NonceDomain::Filter, hu);
                    pasta_sim::enc_multi_block(&bits, &do_in.k_sym, nonce, params).concat()
                })
                .collect()
        })
        .collect();

    // Index matrix (only DO_1), in its own nonce domain
    let do1_index_messages: Vec<Vec<u8>> = (0..u)
        .into_par_iter()
        .map(|hu| {
            let all_indices: Vec<usize> = do1_elems
                .iter()
                .flat_map(|x| hashes.get(hu).positions(x, cfg.n_bits))
                .collect();
            let nonce = derive_nonce(&sid, NonceDomain::Index, hu);
            let k_sym = &do_inputs[0].k_sym;
            if cmux {
                let row = n_b * t;
                let mut onehot = vec![0u8; idx_bits_total];
                for (i, p) in all_indices.iter().enumerate() {
                    onehot[i * row + p] = 1;
                }
                pasta_sim::enc_multi_block(&onehot, k_sym, nonce, params).concat()
            } else {
                pasta_sim::enc_indices_multi_block(&all_indices, bits_per_idx, k_sym, nonce, params).concat()
            }
        })
        .collect();
    let t_sim_enc = t0.elapsed().as_secs_f64();
    eprintln!(
        "[psi-alt] [SIM enc] {} filters + {} index matrices (multi-block): {:.3} ms",
        u, u, t_sim_enc * 1e3
    );

    // --- Filter OT (n instances) + Index OT (1 instance), same σ ---
    let t0 = Instant::now();
    let mut rng = rand::thread_rng();
    let mut filter_states = Vec::with_capacity(n);
    let mut filter_p1s = Vec::with_capacity(n);
    // Phase 1 for every DO's filter OT instance
    for _ in 0..n {
        let (st, p1) = ot_phase1(u, &mut rng);
        filter_states.push(st);
        filter_p1s.push(p1);
    }
    // Phase 2 for the first DO establishes the shared σ
    let ttp1 = ot_phase2(u, &filter_p1s[0], &mut rng)?;
    let sigma = ttp1.sigma;
    let mut filter_ttp_outs = vec![ttp1];
    // Subsequent DOs reuse the same σ
    for a in 1..n {
        filter_ttp_outs.push(ot_phase2_with_sigma(u, &filter_p1s[a], sigma, &mut rng)?);
    }
    // Index OT instance, also bound to the same σ
    let (idx_state, idx_p1) = ot_phase1(u, &mut rng);
    let idx_ttp_out = ot_phase2_with_sigma(u, &idx_p1, sigma, &mut rng)?;

    // Phase 3 + 4 for each DO's filter OT (independent instances)
    let m_sigmas: Vec<Vec<u8>> = (0..n)
        .into_par_iter()
        .map(|a| {
            let cts = ot_phase3(&filter_states[a], &filter_ttp_outs[a].pk0_bytes, &per_do_messages[a])?;
            ot_phase4(&filter_ttp_outs[a].t, &cts).map(|(_j, m)| m)
        })
        .collect::<Result<_>>()?;
    // Phase 3 + 4 for the index OT
    let idx_cts = ot_phase3(&idx_state, &idx_ttp_out.pk0_bytes, &do1_index_messages)?;
    let (_j, m_a_sigma) = ot_phase4(&idx_ttp_out.t, &idx_cts)?;
    let t_ot = t0.elapsed().as_secs_f64();
    eprintln!("[psi-alt] [OT] σ={} n_b={} n_a={}: {:.3} ms", sigma, n_b, n_a, t_ot * 1e3);

    // --- TTP signs σ (server-to-server authentication) ---
    let sig_sigma = ttp.signer.sign(&sigma_msg(&sid, sigma));
    if !ttp_verifier.verify(&sigma_msg(&sid, sigma), &sig_sigma) {
        return Err(Error::Crypto("bad TTP signature on sigma".into()));
    }

    // --- Transcipher + AND + decrypt, in groups of `lanes` blocks ---
    // Global block_ids: the keystream() counter does not restart per group.
    let lanes = ctx.lanes();
    let n_groups_b = (n_b + lanes - 1) / lanes;
    let n_groups_a = (n_a + lanes - 1) / lanes;
    eprintln!(
        "[psi-alt] [groups] lanes={} -> {} filter groups, {} index groups",
        lanes, n_groups_b, n_groups_a
    );

    let mut t_transcipher = 0.0f64;
    let mut t_eval_and = 0.0f64;
    let mut t_cmux_sim = 0.0f64;
    // Serialised size of the aggregated filter ciphertexts (sum over groups)
    let mut ct_size_bytes = 0usize;
    // cmux mode only: size of the lookup results E_R
    let mut result_size_bytes = 0usize;

    let nonce_b = derive_nonce(&sid, NonceDomain::Filter, sigma);
    let nonce_a = derive_nonce(&sid, NonceDomain::Index, sigma);
    let block_words = |msg: &[u8], b: usize| pasta_sim::bytes_to_words(&msg[b * block_bytes..(b + 1) * block_bytes]);
    // Groups run in batches of one per thread, which bounds memory
    let batch = rayon::current_num_threads().max(1);
    // AND over all DOs of the given filter blocks, one block per lane
    let filter_ct = |ids: &[u64]| -> Result<(Vec<Ciphertext>, f64)> {
        let t0 = Instant::now();
        let cts: Vec<Ciphertext> = (0..n)
            .into_par_iter()
            .map(|a| {
                let words: Vec<Vec<u64>> = ids.iter().map(|&b| block_words(&m_sigmas[a], b as usize)).collect();
                fhe.transcipher(&ctx, &per_do_keys[a], nonce_b, ids, &words)
            })
            .collect::<std::result::Result<_, _>>()?;
        Ok((cts, t0.elapsed().as_secs_f64()))
    };
    let index_ct = |ids: &[u64]| -> Result<Ciphertext> {
        let words: Vec<Vec<u64>> = ids.iter().map(|&b| block_words(&m_a_sigma, b as usize)).collect();
        Ok(fhe.transcipher(&ctx, &per_do_keys[0], nonce_a, ids, &words)?)
    };

    let r_bits: Vec<bool> = if cmux {
        // S_1: encrypted filter, each block replicated in every lane
        let mut e_b = Vec::with_capacity(n_b);
        // Without it, unused slots would leak filter bits to DO_1
        let mask = fhe.lane_mask(&ctx)?;
        for k in 0..n_b {
            let (mut cts, secs) = filter_ct(&vec![k as u64; lanes])?;
            cts.push(mask.clone());
            t_transcipher += secs;
            let t0 = Instant::now();
            let c = fhe.eval_and_all(&ctx, &cts, factors)?;
            t_eval_and += t0.elapsed().as_secs_f64();
            ct_size_bytes += c.to_bytes().len();
            e_b.push(c);
        }
        // S_1: one row (element, hash) per lane
        let mut bits = Vec::with_capacity(m1 * h);
        for r0 in (0..m1 * h).step_by(lanes) {
            let rows = lanes.min(m1 * h - r0);
            let t0 = Instant::now();
            let selector: Vec<Ciphertext> = (0..n_b)
                .into_par_iter()
                .map(|k| {
                    // Fill every lane (repeating the last row): an empty lane would
                    // hold keystream values that expose the filter
                    let ids: Vec<u64> = (r0..r0 + lanes)
                        .map(|r| (r.min(m1 * h - 1) * n_b + k) as u64)
                        .collect();
                    index_ct(&ids)
                })
                .collect::<Result<_>>()?;
            t_transcipher += t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            let e_r = fhe.lookup(&ctx, &e_b, &selector)?;
            t_cmux_sim += t0.elapsed().as_secs_f64();
            result_size_bytes += e_r.to_bytes().len();
            eprintln!("[psi-alt] [cmux] E_R bytes={} (E_B bytes={})", e_r.to_bytes().len(), e_b[0].to_bytes().len());
            // DO_1: the only decryption
            let t0 = Instant::now();
            bits.extend(fhe.decrypt_rows(&ctx, &e_r, rows)?);
            t_cmux_sim += t0.elapsed().as_secs_f64();
            eprintln!("[psi-alt] [cmux] rows {}/{} done", r0 + rows, m1 * h);
        }
        bits
    } else {
        // Simulated CMUX: decrypt filter and indices, then look up in plaintext
        let group_ids = |g: usize, total: usize| -> Vec<u64> {
            (g * lanes..((g + 1) * lanes).min(total)).map(|b| b as u64).collect()
        };
        let mut b_bits_all: Vec<bool> = Vec::with_capacity(n_b * t);
        for first in (0..n_groups_b).step_by(batch) {
            let range = first..(first + batch).min(n_groups_b);
            let t0 = Instant::now();
            let groups: Vec<(usize, Vec<Ciphertext>)> = range
                .into_par_iter()
                .map(|g| {
                    let ids = group_ids(g, n_b);
                    filter_ct(&ids).map(|(cts, _)| (ids.len(), cts))
                })
                .collect::<Result<_>>()?;
            t_transcipher += t0.elapsed().as_secs_f64();

            let t0 = Instant::now();
            let ands: Vec<(usize, Ciphertext)> = groups
                .into_par_iter()
                .map(|(len, cts)| fhe.eval_and_all(&ctx, &cts, n).map(|c| (len, c)))
                .collect::<std::result::Result<_, _>>()?;
            t_eval_and += t0.elapsed().as_secs_f64();

            let t0 = Instant::now();
            for (len, e_b) in &ands {
                ct_size_bytes += e_b.to_bytes().len();
                b_bits_all.extend(fhe.decrypt_bits(&ctx, e_b, len * t)?);
            }
            t_cmux_sim += t0.elapsed().as_secs_f64();
            eprintln!("[psi-alt] [filters] groups {}/{} done", (first + batch).min(n_groups_b), n_groups_b);
        }
        b_bits_all.truncate(cfg.n_bits);

        let mut a_bits_all: Vec<bool> = Vec::with_capacity(n_a * t);
        for first in (0..n_groups_a).step_by(batch) {
            let range = first..(first + batch).min(n_groups_a);
            let t0 = Instant::now();
            let cts: Vec<(usize, Ciphertext)> = range
                .into_par_iter()
                .map(|g| {
                    let ids = group_ids(g, n_a);
                    index_ct(&ids).map(|c| (ids.len(), c))
                })
                .collect::<Result<_>>()?;
            t_transcipher += t0.elapsed().as_secs_f64();

            let t0 = Instant::now();
            for (len, ct) in &cts {
                a_bits_all.extend(fhe.decrypt_bits(&ctx, ct, len * t)?);
            }
            t_cmux_sim += t0.elapsed().as_secs_f64();
            eprintln!("[psi-alt] [indices] groups {}/{} done", (first + batch).min(n_groups_a), n_groups_a);
        }
        a_bits_all.truncate(idx_bits_total);

        let t0 = Instant::now();
        let mut bits = Vec::with_capacity(m1 * h);
        for i in 0..m1 * h {
            // Reconstruct each index from its little-endian bit encoding
            let idx = (0..bits_per_idx)
                .fold(0usize, |acc, k| acc | (a_bits_all[i * bits_per_idx + k] as usize) << k);
            // Out of range means corrupted decryption: fail instead of answering "absent"
            let bit = b_bits_all
                .get(idx)
                .ok_or_else(|| Error::Protocol(format!("decrypted index {idx} out of range")))?;
            bits.push(*bit);
        }
        t_cmux_sim += t0.elapsed().as_secs_f64();
        bits
    };

    eprintln!(
        "[psi-alt] [transcipher] total {:.3} s | [eval_and] {:.3} s | [CMUX-sim] decrypt+{} lookup {:.3} s",
        t_transcipher, t_eval_and, m1 * h, t_cmux_sim
    );

    // --- DO_1 decides membership ---
    // An element is in the intersection only if all h lookups return true
    let mut do1_out: Vec<(Vec<u8>, [u8; 32])> = Vec::with_capacity(m1);
    for j in 0..m1 {
        let all_one = (0..h).all(|l| r_bits[j * h + l]);
        let token = if all_one { fresh_token() } else { [0u8; 32] };
        do1_out.push((do1_elems[j].to_vec(), token));
    }

    // --- ground truth + FP/FN ---
    // Build the true set intersection across all data owners
    let all_sets: Vec<HashSet<_>> = do_inputs
        .iter()
        .map(|d| d.elements.iter().cloned().collect())
        .collect();
    let expected: Vec<Vec<u8>> = do1_elems
        .iter()
        .filter(|x| all_sets.iter().all(|s| s.contains(**x)))
        .map(|x| x.to_vec())
        .collect();
    // Elements for which DO_1 issued a non-zero token
    let found: Vec<Vec<u8>> = do1_out
        .iter()
        .filter(|(_, tk)| *tk != [0u8; 32])
        .map(|(x, _)| x.clone())
        .collect();

    let expected_set: HashSet<_> = expected.iter().cloned().collect();
    let found_set: HashSet<_> = found.iter().cloned().collect();
    let false_positives = found_set.difference(&expected_set).count();
    let false_negatives = expected_set.difference(&found_set).count();

    // --- Communication cost (same accounting as Algorithm 1, no TEE) ---
    // One OT instance per DO for the filters, plus one for the index matrix of DO_1.
    // The table R sent by S_1 to DO_1 is NOT counted: the CMUX is simulated.
    let ot_ctrl = (u - 1) * 32 + 32 + 32 + 32; // DO->TTP + TTP->DO + TTP->S
    let m_b_len = m_sigmas[0].len(); // filter OT message (bytes)
    let m_a_len = m_a_sigma.len();   // index OT message (bytes)
    let tag_len = TAG_BITS / 8;
    let comm_total_bytes = n * ot_ctrl
        + n * u * (m_b_len + tag_len)
        + ot_ctrl
        + u * (m_a_len + tag_len)
        // S_a -> S_1 (index ciphertexts are transciphered at S_1), then E_R in cmux mode
        + n * ct_size_bytes
        + result_size_bytes;

    let total_s = t_run.elapsed().as_secs_f64();
    eprintln!(
        "[psi-alt] === E2E done in {:.3}s | σ={} | n_b={} n_a={} | |exp|={} | |found|={} | FP={} | FN={} ===",
        total_s, sigma, n_b, n_a, expected.len(), found.len(), false_positives, false_negatives
    );

    Ok(E2eResultAlt {
        sid,
        sigma,
        do1_out,
        expected_intersection: expected,
        found_intersection: found,
        false_positives,
        false_negatives,
        n_b_blocks: n_b,
        n_a_blocks: n_a,
        total_s,
        fhe_setup_s: t_fhe_setup,
        pack_key_s: t_pack_key,
        sim_enc_s: t_sim_enc,
        ot_s: t_ot,
        transcipher_s: t_transcipher,
        eval_and_s: t_eval_and,
        cmux_sim_s: t_cmux_sim,
        ct_size_bytes,
        comm_total_bytes,
    })
}

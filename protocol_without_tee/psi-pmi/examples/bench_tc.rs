//! Alg 2 with TFHE transciphers.
//!   --cipher grain|kreyvium|aes|aes-shortint|rasta-shortint
//!   --n 2 --u 4 --n-bits 8 --hash-k 1 --set-size 2 --runs 1 --out bench_tc.csv
//!   --pbs       homomorphic lookup (bootstrapped MUX tree) instead of the simulated one
//!   --estimate  time one transcipher of --sample bits and extrapolate
use std::io::Write;
use std::time::Instant;

use psi_pmi::psi::{DataOwnerInput, E2eConfig};
use psi_pmi::tc::{run_alg2, run_alg2_pbs, BitBackend, Boolean, Shortint};
use transieve::cipher::{CipherSpec, ShortintKeys};

struct Args {
    cipher: String,
    n: usize,
    u: usize,
    n_bits: usize,
    k: usize,
    set: usize,
    runs: usize,
    out: String,
    sample: usize,
    estimate: bool,
    pbs: bool,
}

fn args() -> anyhow::Result<Args> {
    let mut a = Args { cipher: "grain".into(), n: 2, u: 4, n_bits: 8, k: 1, set: 2, runs: 1,
                       out: "bench_tc.csv".into(), sample: 128, estimate: false,
                       pbs: false };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        if flag == "--estimate" {
            a.estimate = true;
            continue;
        }
        if flag == "--pbs" {
            a.pbs = true;
            continue;
        }
        let v = it.next().ok_or_else(|| anyhow::anyhow!("{flag} needs a value"))?;
        match flag.as_str() {
            "--cipher" => a.cipher = v,
            "--n" => a.n = v.parse()?,
            "--u" => a.u = v.parse()?,
            "--n-bits" => a.n_bits = v.parse()?,
            "--hash-k" => a.k = v.parse()?,
            "--set-size" => a.set = v.parse()?,
            "--runs" => a.runs = v.parse()?,
            "--out" => a.out = v,
            "--sample" => a.sample = v.parse()?,
            _ => anyhow::bail!("unknown argument {flag}"),
        }
    }
    Ok(a)
}

fn run<B: BitBackend>(a: &Args, fhe: B, setup_s: f64) -> anyhow::Result<()> {
    let cipher = fhe.cipher();
    if a.estimate {
        let key: Vec<_> = (0..cipher.key_bits()).map(|i| fhe.encrypt(i % 3 == 0)).collect();
        let bits = a.sample.max(1);
        let t0 = Instant::now();
        let (out, t) = fhe.transcipher(&key, &vec![false; bits]);
        let wall = t0.elapsed().as_secs_f64();
        // Cost model: one warm-up per stream plus a constant cost per bit
        let per_bit = if t.bits > 0 { t.s_per_bit() } else { (wall - t.init_s) / out.len() as f64 };
        let width = (usize::BITS - a.n_bits.saturating_sub(1).leading_zeros()).max(1) as usize;
        let index_bits = a.set * a.k * width;
        let tc = (a.n + 1) as f64 * t.init_s + (a.n * a.n_bits + index_bits) as f64 * per_bit;
        println!("cipher={} sample={} wall_s={wall:.2} init_s={:.2} ms_per_bit={:.1}",
                 a.cipher, out.len(), t.init_s, per_bit * 1e3);
        println!("estimated transcipher time (sequential): {tc:.0} s = {:.2} h", tc / 3600.0);
        // PBS lookup: time a few MUX gates and scale
        let t0 = Instant::now();
        for i in 0..20 {
            let _ = fhe.mux(&key[i % key.len()], &key[(i + 1) % key.len()], &key[(i + 2) % key.len()]);
        }
        let per_mux = t0.elapsed().as_secs_f64() / 20.0;
        let muxes = a.set * a.k * a.n_bits.saturating_sub(1);
        println!("PBS lookup: {muxes} MUX at {:.1} ms = {:.2} h sequential",
                 per_mux * 1e3, muxes as f64 * per_mux / 3600.0);
        println!("FHE bit = {} bytes, FHE key per message = {} bytes",
                 fhe.ct_bytes(&key[0]), fhe.ct_bytes(&key[0]) * key.len());
        return Ok(());
    }
    let new = !std::path::Path::new(&a.out).exists();
    let mut w = std::fs::OpenOptions::new().create(true).append(true).open(&a.out)?;
    if new {
        writeln!(w, "run,cipher,n,u,n_bits,hash_k,set_size,sigma,total_s,fhe_setup_s,pack_key_s,sim_enc_s,ot_s,transcipher_s,eval_and_s,cmux_sim_s,false_positives,false_negatives,ct_size_bytes,comm_total_bytes")?;
    }
    for r in 0..a.runs {
        let cfg = E2eConfig {
            u: a.u,
            n_bits: a.n_bits,
            hash_k: a.k,
            seeds: (0..a.u).map(|i| [(i % 255) as u8 + 1; 32]).collect(),
        };
        // First third (at least one) of each set is shared
        let inputs = (0..a.n)
            .map(|p| DataOwnerInput {
                elements: (0..a.set)
                    .map(|i| {
                        let owner = if i < (a.set / 3).max(1) { a.n } else { p };
                        format!("{owner}_{i}").into_bytes()
                    })
                    .collect(),
                k_sym: vec![p as u8 + 7; 32],
            })
            .collect();
        let runner = if a.pbs { run_alg2_pbs::<B> } else { run_alg2::<B> };
        let x = runner(&fhe, setup_s, &cfg, inputs)?;
        let label = if a.pbs { format!("{}+pbs", a.cipher) } else { a.cipher.clone() };
        writeln!(w, "{r},{},{},{},{},{},{},{},{:.3},{:.3},{:.3},{:.6},{:.6},{:.3},{:.3},{:.3},{},{},{},{}",
                 label, a.n, a.u, a.n_bits, a.k, a.set, x.sigma, x.total_s, x.fhe_setup_s,
                 x.pack_key_s, x.sim_enc_s, x.ot_s, x.transcipher_s, x.eval_and_s, x.cmux_sim_s,
                 x.false_positives, x.false_negatives, x.ct_size_bytes, x.comm_total_bytes)?;
        println!("run {r}: total={:.1}s FP={} FN={}", x.total_s, x.false_positives, x.false_negatives);
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let a = args()?;
    let spec = CipherSpec::parse(&a.cipher).ok_or_else(|| anyhow::anyhow!("unknown cipher"))?;
    let t0 = Instant::now();
    match spec {
        CipherSpec::Boolean(cipher) => {
            let keys = transieve::fhe::Keys::generate();
            run(&a, Boolean { cipher, keys }, t0.elapsed().as_secs_f64())
        }
        CipherSpec::Shortint(cipher) => {
            let keys = ShortintKeys::generate(cipher.parameters());
            run(&a, Shortint { cipher, keys }, t0.elapsed().as_secs_f64())
        }
        CipherSpec::Bfv(_) => anyhow::bail!("for Pasta/BFV use the bench_e2e_alt example"),
    }
}

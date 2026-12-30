use psi_pmi::pasta_fhe::{PastaFhe, TransievePasta};
use psi_pmi::sim::pasta_sim;
use transieve::cipher::bfv::pasta::PASTA3;

// The secret-key holder must learn the selected entries and nothing else
#[test]
fn lookup_returns_entries_and_nothing_else() {
    let fhe = TransievePasta { params: PASTA3, force_degree: Some(8192) };
    let ctx = fhe.setup(2).unwrap();
    let key = [7u8; 32];
    let key_ct = fhe.pack_key(&ctx, &key).unwrap();
    let t = PASTA3.t;
    let lanes = ctx.lanes();
    let enc = |rows: &[Vec<u8>], nonce: [u64; 2]| {
        let bits = rows.concat();
        let words: Vec<Vec<u64>> = pasta_sim::enc_blocks(&bits, &key, nonce, PASTA3)
            .iter()
            .map(|b| pasta_sim::bytes_to_words(b))
            .collect();
        let ids: Vec<u64> = (0..words.len() as u64).collect();
        fhe.transcipher(&ctx, &key_ct, nonce, &ids, &words).unwrap()
    };
    let table: Vec<u8> = (0..t).map(|i| (i % 3 == 0) as u8).collect();
    let index = |r: usize| (r * 37) % t;
    let selector: Vec<Vec<u8>> = (0..lanes)
        .map(|r| (0..t).map(|i| (i == index(r)) as u8).collect())
        .collect();
    let e_b = enc(&vec![table.clone(); lanes], [1, 2]);
    let mask = fhe.lane_mask(&ctx).unwrap();
    let masked = fhe.eval_and_all(&ctx, &[e_b, mask], 2).unwrap();
    let e_r = fhe.lookup(&ctx, &[masked], &[enc(&selector, [3, 4])]).unwrap();

    let slots = ctx.unpack(&e_r).unwrap();
    for (s, &v) in slots.iter().enumerate() {
        let (r, i) = (s / (2 * t), s % (2 * t));
        let want = if r < lanes && i == index(r) { table[i] as u64 } else { 0 };
        assert_eq!(v, want, "slot {s}");
    }
    let got = fhe.decrypt_rows(&ctx, &e_r, lanes).unwrap();
    assert!((0..lanes).all(|r| got[r] == (table[index(r)] == 1)));
}

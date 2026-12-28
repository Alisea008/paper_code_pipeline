#[test]
fn lookup_returns_entries_and_nothing_else() {
    use transieve::cipher::bfv::pasta::{encrypt, PastaBfv, PastaParams, P};
    let params = PastaParams { t: 4, rounds: 2 };
    let pb = PastaBfv::new_with_sop(params, 8192, 2).unwrap();
    let key: Vec<u64> = (0..8u64).map(|i| (i * 7 + 1) % P).collect();
    let key_ct = pb.pack_key(&key[..4], &key[4..]).unwrap();
    let enc = |msgs: &[Vec<u64>], nonce: [u64; 2]| {
        let ids: Vec<u64> = (0..msgs.len() as u64).collect();
        let words: Vec<Vec<u64>> = msgs
            .iter()
            .zip(&ids)
            .map(|(m, &b)| {
                let ks = transieve::cipher::bfv::pasta::keystream_block(&key, nonce, b, params);
                m.iter().zip(ks).map(|(x, k)| (x + k) % P).collect()
            })
            .collect();
        let refs: Vec<&[u64]> = words.iter().map(Vec::as_slice).collect();
        pb.transcipher_recover_blocks(&key_ct, nonce, &ids, &refs).unwrap()
    };
    let _ = encrypt;
    let table = vec![1u64, 0, 1, 1];
    let selector: Vec<Vec<u64>> = (0..4).map(|r| (0..4).map(|i| (i == r) as u64).collect()).collect();
    let e_b = enc(&vec![table.clone(); pb.lanes()], [1, 2]);
    let e_a = enc(&selector, [3, 4]);
    let out = pb.unpack(&pb.lookup_onehot(&[e_b], &[e_a], 4).unwrap()).unwrap();
    for (slot, &v) in out.iter().enumerate() {
        let want = if slot % 8 == 0 && slot / 8 < 4 { table[slot / 8] } else { 0 };
        assert_eq!(v, want, "slot {slot}");
    }
}

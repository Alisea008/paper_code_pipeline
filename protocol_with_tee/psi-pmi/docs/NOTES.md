# Notes and open items

- **CMUX.** The pipeline contains no CMUX, real or simulated. BFV here has no TFHE-style CMUX.
  A levelled CMUX on bits can be written with `ThresholdCircuit.terms`; it is not added because
  no protocol step would call it.
- **Real TEE.** Needs suitable hardware (for example a TDX or SEV-SNP VM) and a real
  `Attestation` implementation.
- **Backend.** A public/evaluation/secret key split in Transieve would be needed to separate
  S from the TEE and to run parties as processes.
- **Noise.** The 0/1 check on decrypted slots catches exhausted noise with high probability;
  it is not a noise budget measurement.
- **Other ciphers.** `aes128.rs` and `dasta.rs` for BFV are empty in Transieve, and BFV Rasta
  is not wired in. They are not offered.
- **TFHE verification.** All six ciphers were run end to end only with reduced, insecure toy
  parameters (logic check). Run the tests with the real parameters on target hardware.

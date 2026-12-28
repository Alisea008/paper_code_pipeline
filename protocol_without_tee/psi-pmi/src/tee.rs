//! Interface sketch for a TEE variant (see `docs/GAPS.md`). No implementation is
//! provided on purpose: a mock that "verifies" quotes is too easy to ship.

use crate::{types::Sid, Result};

/// Runs inside the enclave.
pub trait Attestor {
    /// Hardware quote binding the enclave's public key to this session.
    fn quote(&self, sid: &Sid, enclave_pk: &[u8]) -> Result<Vec<u8>>;
}

/// Runs at each data owner before any secret is released.
pub trait QuoteVerifier {
    /// Must check the vendor signature chain, code measurement, TCB status,
    /// and that the report data matches `sid` and `enclave_pk`.
    fn verify(&self, quote: &[u8], sid: &Sid, enclave_pk: &[u8]) -> Result<()>;
}

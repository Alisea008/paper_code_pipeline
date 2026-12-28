//! Messaggi fra le parti simulate (un thread per DO, uno per il TTP, il thread
//! chiamante per S + TEE), trasportati su canali `std::sync::mpsc`.
//! I canali sono in-process: NON sono cifrati ne' autenticati.

use std::sync::mpsc::{Receiver, Sender};

use curve25519_dalek::ristretto::RistrettoPoint;
use zeroize::Zeroizing;

use crate::ot::{OtCiphertext, OtPhase1Msg};
use crate::tee::TeeHostInputPasta;
use crate::{Error, Result};

/// DO -> TTP
pub struct ToTtp {
    pub party: usize,
    pub phase1: OtPhase1Msg,
}

/// Verso il server S (e, attraverso S, il TEE).
pub enum ToServer {
    /// TTP -> S: T firmato per il DO `party`.
    SignedT { party: usize, t: RistrettoPoint, sig: Vec<u8> },
    /// TTP -> TEE: sigma firmato.
    Sigma { sigma: usize, sig: Vec<u8> },
    /// DO -> TEE: chiave simmetrica da impacchettare sotto FHE.
    Key { party: usize, k_sym: Zeroizing<Vec<u8>> },
    /// DO -> S: i `u` ciphertext OT.
    Transfer { party: usize, cts: Vec<OtCiphertext>, sim_enc_s: f64, ot_s: f64 },
    /// DO_1 -> TEE, dopo aver verificato il quote.
    HostInput(TeeHostInputPasta),
}

pub fn send<T>(tx: &Sender<T>, msg: T) -> Result<()> {
    tx.send(msg).map_err(|_| Error::Channel("receiver dropped".into()))
}

pub fn recv<T>(rx: &Receiver<T>) -> Result<T> {
    rx.recv().map_err(|_| Error::Channel("sender dropped".into()))
}

# Gap non colmati

## CMUX reale
`src/cmux.rs` definisce il gate e l'albero di selezione, testati solo in chiaro.
Mancano: un backend FHE, `E_A` nel formato richiesto dal backend (BFV slot-wise
non è un selettore TFHE: serve scheme switching, oppure una lookup BFV con
prodotti esterni), e la separazione tra `pk/evk` (S_1) e `sk`.

## TEE reale
`src/tee.rs` contiene solo le interfacce. Mancano enclave, verifica della quote,
rilascio delle chiavi dopo attestazione, sealing per l'anti-replay.

## Esecuzione distribuita
Tutto gira in un processo. Servono formato dei messaggi versionato, canali
autenticati (es. mTLS), accordo su `sid`, registro dei `sid` visti.
`net.rs` resta non usato.

## Identità
La chiave TTP è generata a ogni run e verificata dallo stesso processo: la firma
di `σ` oggi non autentica nulla. Serve una chiave persistente distribuita fuori banda.

## Altro non fatto
Unificazione con Algorithm 1 (codice non fornito), logging con `tracing`,
nuove opzioni CLI, pipeline tra fasi, riduzione della memoria, fuzzing,
`cargo-deny`/`audit`/coverage.

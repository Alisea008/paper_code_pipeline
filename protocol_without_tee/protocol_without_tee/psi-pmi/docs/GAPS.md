# Gap non colmati

## Esecuzione distribuita
Tutto gira in un processo. Servono formato dei messaggi versionato, canali
autenticati (es. mTLS), accordo su `sid`, registro dei `sid` visti.
`net.rs` resta non usato.

## Identità
La chiave TTP è generata a ogni run e verificata dallo stesso processo: la firma
di `σ` oggi non autentica nulla. Serve una chiave persistente distribuita fuori banda.



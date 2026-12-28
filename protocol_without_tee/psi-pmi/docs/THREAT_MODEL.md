# Threat model (stato attuale)

**Assunzione:** parti semi-oneste. Nessuna garanzia contro un avversario attivo.

## Chi vede cosa nel codice attuale
| Soggetto | Vede |
|---|---|
| Detentore di `sk` (oggi S_1, nello stesso processo) | filtro intersezione, indici di DO_1, e potenzialmente tutte le `k_sym` impacchettate |
| TTP | `σ`, `T`; è fidato per campionare `σ` in modo uniforme |
| Ricevente OT | `σ`, il messaggio scelto, le lunghezze (quindi \|set di DO_1\|) |

Con i seed pubblici, gli indici in chiaro permettono un attacco a dizionario sul set di DO_1.

## Parametri FHE
Transieve usa `13 + ceil(log2 n)` moduli da 50 bit per PASTA-3.

| Grado | Bit massimi a 128 bit | Esito |
|---|---|---|
| 8192 (default) | 218 | NON sicuro (700 bit già con n=2) |
| 16384 | 438 | NON sicuro |
| 32768 | 881 | sicuro fino a n=16 |

Il default non è stato cambiato: il programma stampa un warning.

## PASTA
Transieve genera matrici e costanti con `StdRng` seminato da (nonce, counter):
non è PASTA-3 standard e l'algoritmo di `StdRng` può cambiare tra versioni di `rand`.
Entrambi i lati devono usare la stessa versione (tenere `Cargo.lock`).

## Cosa NON è protetto
- DO malevolo che dichiara un filtro arbitrario (es. tutti 1).
- TTP collusa con un server; `σ` non è verificabile (servirebbe commit-reveal o VRF).
- Integrità verso chi conosce la chiave OT.
- `do1_out`, `expected_intersection`, `found_intersection` sono copie non zeroizzate.
- Canali laterali in Transieve e `fhe`.

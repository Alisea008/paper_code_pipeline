# Lookup omomorfica (`--cmux`)

S_1 calcola `R[r] = <onehot(A_r), E_B>` con la sola `rk/ek`; DO_1 decifra solo R.
Non è un albero CMUX binario: richiederebbe almeno ceil(log2 n_bits) >= 7 livelli,
contro un solo livello in più del selettore one-hot.

## Installazione
1. `cd Transieve-main && patch -p1 < ../transieve-cmux.patch`
2. Copiare `psi-pmi/` sopra il progetto. Il codice richiede la patch anche senza `--cmux`.

## Costo
La matrice degli indici passa da `m1*h*ceil(log2 n_bits)` a `m1*h*n_b*128` bit.
Transcipher: `n*n_b` per il filtro, più `n_b` ogni `lanes` righe
(lanes = grado/512). Adatto a `n_bits` piccoli.

## Limiti
- `sk`, `rk`, `ek` stanno nello stesso oggetto: la separazione S_1 / DO_1 è solo logica.
- Nessun noise flooding: il rumore di E_R può rivelare a DO_1 informazioni sul filtro.
- Un livello in più: con parametri sicuri (grado 32768) n al massimo 8.
- Testato solo a grado 8192 (non sicuro) con n=2. n=3 termina per memoria qui (3,8 GB).
  La tenuta del rumore per n>2 e a 32768 non è verificata.

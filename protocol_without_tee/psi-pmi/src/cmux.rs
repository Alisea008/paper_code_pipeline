//! Scaffolding for a homomorphic lookup. NOT wired into `psi`: the protocol
//! still decrypts and looks up in plaintext (see `docs/GAPS.md`).

/// Minimal gate set a backend must offer to evaluate a lookup table.
pub trait Cmux {
    type Selector;
    type Value: Clone;
    /// Returns `if_one` when `sel` encrypts 1, otherwise `if_zero`.
    fn cmux(&self, sel: &Self::Selector, if_one: &Self::Value, if_zero: &Self::Value) -> Self::Value;
}

/// CMUX tree: selects `table[index]`, index bits little-endian. `pad` fills the
/// table up to a power of two. Returns `None` if the table is too large.
pub fn lookup<C: Cmux>(
    backend: &C,
    table: &[C::Value],
    index_bits: &[C::Selector],
    pad: C::Value,
) -> Option<C::Value> {
    let size = 1usize.checked_shl(u32::try_from(index_bits.len()).ok()?)?;
    if table.len() > size {
        return None;
    }
    let mut level = table.to_vec();
    level.resize(size, pad);
    for sel in index_bits {
        level = level.chunks(2).map(|p| backend.cmux(sel, &p[1], &p[0])).collect();
    }
    level.pop()
}

/// Plaintext backend, for tests only.
pub struct Clear;

impl Cmux for Clear {
    type Selector = bool;
    type Value = bool;
    fn cmux(&self, sel: &bool, if_one: &bool, if_zero: &bool) -> bool {
        if *sel { *if_one } else { *if_zero }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_matches_direct_indexing() {
        let table = [true, false, false, true, true];
        for i in 0..8usize {
            let bits: Vec<bool> = (0..3).map(|k| (i >> k) & 1 == 1).collect();
            let want = table.get(i).copied().unwrap_or(false);
            assert_eq!(lookup(&Clear, &table, &bits, false), Some(want), "index {i}");
        }
    }
}

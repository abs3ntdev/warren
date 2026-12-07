//! Compact, immutable domain set used by the blocking engine.
//!
//! One open-addressing table of `u64` slots (`fingerprint:32 | arena offset + 1:32`, load factor
//! ~0.8, fastrange start + linear probing) over a byte arena of `[len u8][mask id u16|u32][bytes]`
//! records. Each domain carries a deduplicated bit mask (a row in a small mask table), so the same
//! domain from many lists is stored once.
//!
//! Hashes are computed over labels right to left, so the hash of `a.b.c` extends the hash of
//! `b.c`: a lookup hashes the query name once ([`for_each_suffix`]) and probes every suffix without
//! allocating.

use std::collections::HashMap;
use std::sync::LazyLock;

/// Longest name handled on the fast path (DNS limit is 253 without the trailing dot).
pub const MAX_NAME: usize = 255;

const K: u64 = 0x9E37_79B9_7F4A_7C15;
const SEED: u64 = 0x243F_6A88_85A3_08D3;

fn random_seed() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_ok() {
        u64::from_ne_bytes(b)
    } else {
        SEED
    }
}

static PROCESS_SEED: LazyLock<u64> = LazyLock::new(random_seed);

#[inline(always)]
fn read_tail(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w[..b.len()].copy_from_slice(b);
    u64::from_le_bytes(w)
}

/// Extend a suffix hash state with one more (leftward) label.
#[inline(always)]
pub fn step(h: u64, label: &[u8]) -> u64 {
    let mut h = (h ^ label.len() as u64).wrapping_mul(K).rotate_left(31);
    let (chunks, r) = label.as_chunks::<8>();
    for c in chunks {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K).rotate_left(27);
    }
    if !r.is_empty() {
        h = (h ^ read_tail(r)).wrapping_mul(K).rotate_left(27);
    }
    h
}

/// Final mix of a suffix state into the table hash.
#[inline(always)]
pub fn finish(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

/// Call `f(start, hash)` for every suffix of `name` (already lowercase, no trailing dot),
/// shallowest (TLD) first, ending with the full name (`start == 0`), using `seed` directly as
/// the initial hash state.
#[inline(always)]
pub fn for_each_suffix_seeded(name: &[u8], seed: u64, mut f: impl FnMut(usize, u64)) {
    let mut h = seed;
    let mut end = name.len();
    let mut i = end;
    while i > 0 {
        i -= 1;
        if name[i] == b'.' {
            h = step(h, &name[i + 1..end]);
            f(i + 1, finish(h));
            end = i;
        }
    }
    h = step(h, &name[..end]);
    f(0, finish(h));
}

/// Hash of a whole domain with `seed` (same value [`for_each_suffix_seeded`] yields at `start == 0`).
#[inline(always)]
pub fn hash_domain_seeded(d: &[u8], seed: u64) -> u64 {
    let mut out = 0;
    for_each_suffix_seeded(d, seed, |s, h| {
        if s == 0 {
            out = h
        }
    });
    out
}

/// Call `f(start, hash)` for every suffix of `name` (already lowercase, no trailing dot),
/// shallowest (TLD) first, ending with the full name (`start == 0`).
#[inline(always)]
pub fn for_each_suffix(name: &[u8], f: impl FnMut(usize, u64)) {
    for_each_suffix_seeded(name, *PROCESS_SEED, f);
}

/// Hash of a whole domain (same value [`for_each_suffix`] yields at `start == 0`).
pub fn hash_domain(d: &[u8]) -> u64 {
    hash_domain_seeded(d, *PROCESS_SEED)
}

/// Copy `name` ASCII-lowercased into `buf`, dropping trailing dots (same as
/// `rewrite::normalize`). Returns the length, or `None` when too long or not ASCII (callers
/// then take the IDNA slow path).
#[inline(always)]
pub fn lower_into(name: &str, buf: &mut [u8; MAX_NAME]) -> Option<usize> {
    let b = name.as_bytes();
    let mut n = b.len();
    while n > 0 && b[n - 1] == b'.' {
        n -= 1;
    }
    let b = &b[..n];
    if n > MAX_NAME {
        return None;
    }
    for (o, &c) in buf.iter_mut().zip(b) {
        if c >= 0x80 {
            return None;
        }
        *o = c.to_ascii_lowercase();
    }
    Some(b.len())
}

/// Mask layout: every source owns one byte. Bits 0..=2 = block {Suffix, Exact, SubdomainsOnly},
/// bits 4..=6 = allow {Suffix, Exact, SubdomainsOnly}.
pub const SRC_BITS: usize = 8;
const LANE_SUFFIX: u64 = 0x1111_1111_1111_1111;
/// Kind bits that apply when the probed suffix is the full query name (Suffix, Exact).
pub const APPLY_FULL: u64 = 0x3333_3333_3333_3333;
/// Kind bits that apply when the probed suffix is a proper ancestor (Suffix, SubdomainsOnly).
pub const APPLY_PROPER: u64 = 0x5555_5555_5555_5555;
/// Allow bits of every source.
pub const ALLOW_BITS: u64 = 0xF0F0_F0F0_F0F0_F0F0;
/// Block bits of every source.
pub const BLOCK_BITS: u64 = 0x0F0F_0F0F_0F0F_0F0F;

/// Bit index for (`source`, allow?, match kind 0=Suffix 1=Exact 2=SubdomainsOnly).
pub const fn bit(source: usize, allow: bool, matching: usize) -> usize {
    source * SRC_BITS + if allow { 4 } else { 0 } + matching
}

/// For each kind bit in `m`, the Suffix bit of the same source and kind an ancestor must carry
/// to make it redundant.
#[inline]
pub fn suffix_need(m: u64) -> u64 {
    (m | m >> 1 | m >> 2) & LANE_SUFFIX
}

/// What an ancestor entry implies for every name strictly below it: its Suffix and
/// SubdomainsOnly bits, as Suffix bits.
#[inline]
pub fn ancestor_cover(m: u64) -> u64 {
    (m | m >> 2) & LANE_SUFFIX
}

/// Immutable compiled set: domain -> mask row.
#[derive(Debug, Clone, Default)]
pub struct CompiledSet {
    slots: Box<[u64]>,
    arena: Box<[u8]>,
    masks: Box<[u64]>,
    words: usize,
    wide: bool,
    len: usize,
    seed: u64,
}

/// Byte sizes of a [`CompiledSet`].
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct SetBytes {
    pub table: usize,
    pub arena: usize,
    pub masks: usize,
}

impl CompiledSet {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Per-build randomized hash seed.
    pub fn seed(&self) -> u64 {
        self.seed
    }
    /// Mask width in `u64` words.
    pub fn words(&self) -> usize {
        self.words
    }
    pub fn mask_count(&self) -> usize {
        self.masks.len().checked_div(self.words).unwrap_or(0)
    }
    pub fn bytes(&self) -> SetBytes {
        SetBytes {
            table: self.slots.len() * 8,
            arena: self.arena.len(),
            masks: self.masks.len() * 8,
        }
    }

    #[inline(always)]
    fn mask(&self, id: usize) -> &[u64] {
        &self.masks[id * self.words..(id + 1) * self.words]
    }

    #[inline(always)]
    fn record(&self, off: usize) -> (&[u8], usize) {
        let len = self.arena[off] as usize;
        let (id, hdr) = if self.wide {
            (
                u32::from_le_bytes(self.arena[off + 1..off + 5].try_into().unwrap()) as usize,
                5,
            )
        } else {
            (
                u16::from_le_bytes([self.arena[off + 1], self.arena[off + 2]]) as usize,
                3,
            )
        };
        (&self.arena[off + hdr..off + hdr + len], id)
    }

    /// Mask of `key` (lowercase, no trailing dot) given its suffix `hash` computed with
    /// [`Self::seed`] (via [`for_each_suffix_seeded`] or [`hash_domain_seeded`]).
    #[inline(always)]
    pub fn get_hashed(&self, hash: u64, key: &[u8]) -> Option<&[u64]> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let fp = hash as u32;
        let mut i = ((hash as u128 * n as u128) >> 64) as usize;
        loop {
            let s = self.slots[i];
            if s == 0 {
                return None;
            }
            if (s >> 32) as u32 == fp {
                let off = (s as u32 - 1) as usize;
                let len = self.arena[off] as usize;
                if len == key.len() {
                    let (bytes, id) = self.record(off);
                    if bytes == key {
                        return Some(self.mask(id));
                    }
                }
            }
            i += 1;
            if i == n {
                i = 0;
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&[u64]> {
        self.get_hashed(
            hash_domain_seeded(key.as_bytes(), self.seed),
            key.as_bytes(),
        )
    }

    /// Every stored `(domain, mask)` in arena order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u64])> + '_ {
        let mut off = 0;
        let hdr = if self.wide { 5 } else { 3 };
        std::iter::from_fn(move || {
            if off >= self.arena.len() {
                return None;
            }
            let (b, id) = self.record(off);
            off += hdr + b.len();
            Some((std::str::from_utf8(b).expect("utf-8 arena"), self.mask(id)))
        })
    }
}

/// Mutable builder: dedups domains and ORs their masks.
pub struct SetBuilder {
    words: usize,
    index: HashMap<Box<str>, u32>,
    masks: Vec<u64>,
}

/// Counters from [`SetBuilder::finish`].
#[derive(Debug, Clone, Default)]
pub struct BuildOut {
    pub unique: usize,
    pub pruned: usize,
    /// Distinct masks before pruning with their entry counts.
    pub mask_counts: Vec<(Vec<u64>, usize)>,
}

impl SetBuilder {
    /// `bits` = number of mask bits needed.
    pub fn new(bits: usize) -> Self {
        Self {
            words: bits.div_ceil(64).max(1),
            index: HashMap::new(),
            masks: Vec::new(),
        }
    }
    pub fn words(&self) -> usize {
        self.words
    }
    pub fn reserve(&mut self, n: usize) {
        self.index.reserve(n);
        self.masks.reserve(n * self.words);
    }
    fn row(&mut self, domain: &str) -> usize {
        let w = self.words;
        let next = (self.masks.len() / w) as u32;
        let id = match self.index.get(domain) {
            Some(&i) => i,
            None => {
                self.index.insert(domain.into(), next);
                self.masks.resize(self.masks.len() + w, 0);
                next
            }
        } as usize;
        id * w
    }
    /// Set `bit` for `domain` (must be normalized; longer than 255 bytes is ignored).
    pub fn add(&mut self, domain: &str, bit: usize) {
        if domain.is_empty() || domain.len() > MAX_NAME {
            return;
        }
        let r = self.row(domain);
        self.masks[r + bit / 64] |= 1 << (bit % 64);
    }
    /// Number of distinct domains so far.
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    /// Mask rows of every distinct domain.
    pub fn rows(&self) -> std::slice::ChunksExact<'_, u64> {
        self.masks.chunks_exact(self.words)
    }
    /// OR a whole mask (same width) into `domain`.
    pub fn add_mask(&mut self, domain: &str, mask: &[u64]) {
        if mask.iter().all(|&m| m == 0) {
            return;
        }
        let r = self.row(domain);
        // `mask` may be narrower (fewer sources) than the builder.
        for (d, s) in self.masks[r..r + self.words].iter_mut().zip(mask) {
            *d |= s;
        }
    }

    /// Compile. With `prune`, an entry is dropped when every bit it carries is implied by a
    /// proper ancestor of the same source and kind (see [`suffix_need`], [`ancestor_cover`]), so
    /// lookups still reach the same decision through the ancestor.
    pub fn finish(self, prune: bool) -> (CompiledSet, BuildOut) {
        let w = self.words;
        let mut out = BuildOut {
            unique: self.index.len(),
            ..Default::default()
        };
        let mut counts: HashMap<&[u64], usize> = HashMap::new();
        for r in self.masks.chunks_exact(w) {
            *counts.entry(r).or_default() += 1;
        }
        out.mask_counts = counts.into_iter().map(|(m, n)| (m.to_vec(), n)).collect();

        let mut keep: Vec<(&str, u32)> = Vec::with_capacity(self.index.len());
        let mut covered = vec![0u64; w];
        for (d, &id) in &self.index {
            let mask = &self.masks[id as usize * w..(id as usize + 1) * w];
            if prune {
                covered.iter_mut().for_each(|c| *c = 0);
                let mut any = false;
                let mut rest = &d[..];
                while let Some((_, r)) = rest.split_once('.') {
                    rest = r;
                    if let Some(&a) = self.index.get(rest) {
                        any = true;
                        for (c, m) in covered
                            .iter_mut()
                            .zip(&self.masks[a as usize * w..(a as usize + 1) * w])
                        {
                            *c |= ancestor_cover(*m);
                        }
                    }
                }
                if any
                    && mask
                        .iter()
                        .zip(&covered)
                        .all(|(m, c)| suffix_need(*m) & !c == 0)
                {
                    out.pruned += 1;
                    continue;
                }
            }
            keep.push((d, id));
        }
        // Deterministic layout: sort by domain.
        keep.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut mask_ids: HashMap<&[u64], u32> = HashMap::new();
        let mut masks: Vec<u64> = Vec::new();
        let ids: Vec<u32> = keep
            .iter()
            .map(|&(_, id)| {
                let m = &self.masks[id as usize * w..(id as usize + 1) * w];
                *mask_ids.entry(m).or_insert_with(|| {
                    masks.extend_from_slice(m);
                    (masks.len() / w - 1) as u32
                })
            })
            .collect();
        let wide = masks.len() / w > u16::MAX as usize;
        let hdr = if wide { 5 } else { 3 };
        let n = keep.len();
        let nslots = if n == 0 { 0 } else { (n * 5 / 4 + 1).max(8) };
        let seed = random_seed();
        let mut slots = vec![0u64; nslots];
        let mut arena = Vec::with_capacity(keep.iter().map(|(d, _)| d.len() + hdr).sum());
        for (&(d, _), &id) in keep.iter().zip(&ids) {
            let off = arena.len();
            assert!(off < u32::MAX as usize, "arena overflow");
            arena.push(d.len() as u8);
            if wide {
                arena.extend_from_slice(&id.to_le_bytes());
            } else {
                arena.extend_from_slice(&(id as u16).to_le_bytes());
            }
            arena.extend_from_slice(d.as_bytes());
            let h = hash_domain_seeded(d.as_bytes(), seed);
            let mut i = ((h as u128 * nslots as u128) >> 64) as usize;
            while slots[i] != 0 {
                i += 1;
                if i == nslots {
                    i = 0;
                }
            }
            slots[i] = ((h as u32 as u64) << 32) | (off as u64 + 1);
        }
        let set = CompiledSet {
            slots: slots.into_boxed_slice(),
            arena: arena.into_boxed_slice(),
            masks: masks.into_boxed_slice(),
            words: w,
            wide,
            len: n,
            seed,
        };
        (set, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_hashes_match_domain_hashes() {
        let name = b"a.bb.ccc.example.com";
        let mut seen = vec![];
        for_each_suffix(name, |s, h| seen.push((s, h)));
        assert_eq!(seen.len(), 5);
        for (s, h) in seen {
            assert_eq!(
                h,
                hash_domain(&name[s..]),
                "{}",
                std::str::from_utf8(&name[s..]).unwrap()
            );
        }
    }

    #[test]
    fn build_get_iter_prune() {
        let mut b = SetBuilder::new(70);
        b.add("ads.com", 0);
        b.add("x.ads.com", 0);
        b.add("x.ads.com", bit(0, true, 0));
        b.add("y.ads.com", bit(0, false, 1));
        b.add("sub.com", bit(1, false, 2));
        b.add("a.sub.com", bit(1, false, 1));
        b.add("deep.thing.example.org", 69);
        let (s, o) = b.finish(true);
        assert_eq!(o.unique, 6);
        assert_eq!(
            o.pruned, 2,
            "y.ads.com covered by ads.com, a.sub.com by *.sub.com"
        );
        assert_eq!(s.get("x.ads.com").unwrap(), &[0x11, 0]);
        assert!(s.get("y.ads.com").is_none());
        assert_eq!(s.get("deep.thing.example.org").unwrap(), &[0, 1 << 5]);
        assert!(s.get("ads.co").is_none());
        assert_eq!(s.iter().count(), 4);
        assert_eq!(s.mask_count(), 4);
    }

    #[test]
    fn builds_use_distinct_random_seeds() {
        let mut a = SetBuilder::new(8);
        a.add("ads.example", 0);
        let (sa, _) = a.finish(true);
        let mut b = SetBuilder::new(8);
        b.add("ads.example", 0);
        let (sb, _) = b.finish(true);
        assert_ne!(sa.seed(), sb.seed());
        assert_eq!(sa.get("ads.example").unwrap(), &[1]);
        assert_eq!(sb.get("ads.example").unwrap(), &[1]);
    }
}

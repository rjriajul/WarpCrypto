//! AES-256-IGE and SHA-256 with x86-64 CPU instructions, written from FIPS 197 and FIPS 180-4.
//!
//! The safe functions at the end check the CPU at run time and return `false` or `None` when it
//! lacks what they need; the caller then uses the `aes` and `sha2` crates.
//!
//! Why this is sound: every `unsafe fn` here asks one thing of its caller, that the CPU has the
//! features in its `target_feature` list. Memory is reached only through slices and arrays, and
//! `load`, `store` and their 32-byte twin turn a checked 16- or 32-byte array into a pointer.
//! No function reads past one, so a wrong index panics instead of touching other memory.

// On Rust 1.85 every intrinsic is an unsafe call, so each line would need its own block for the
// one reason above. Newer versions made most of them safe, hence the second lint.
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe)]

use core::arch::x86_64::*;
use core::sync::atomic::{Ordering, compiler_fence};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn load(data: &[u8], at: usize) -> __m128i {
    let block: &[u8; 16] = data[at..at + 16].try_into().unwrap();
    _mm_loadu_si128(block.as_ptr().cast())
}

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn store(data: &mut [u8], at: usize, value: __m128i) {
    let block: &mut [u8; 16] = (&mut data[at..at + 16]).try_into().unwrap();
    _mm_storeu_si128(block.as_mut_ptr().cast(), value)
}

/// `K[4 * i..4 * i + 4]`.
#[inline]
#[target_feature(enable = "sse2")]
unsafe fn constants(i: usize) -> __m128i {
    let k: &[u32; 4] = K[4 * i..4 * i + 4].try_into().unwrap();
    _mm_loadu_si128(k.as_ptr().cast())
}

/// An AES-256 key schedule, zeroed when dropped. Filled in place, because a move leaves a copy.
struct Keys([__m128i; 15]);

impl Keys {
    fn zero() -> Self {
        // SAFETY: SSE2, which this needs, is part of every x86-64 CPU.
        Self([unsafe { _mm_setzero_si128() }; 15])
    }

    #[target_feature(enable = "aes")]
    unsafe fn expand(&mut self, key: &[u8; 32], decrypt: bool) {
        #[inline]
        #[target_feature(enable = "sse2")]
        unsafe fn mix(k: __m128i, word: __m128i) -> __m128i {
            let k = _mm_xor_si128(k, _mm_slli_si128::<4>(k));
            let k = _mm_xor_si128(k, _mm_slli_si128::<8>(k));
            _mm_xor_si128(k, word)
        }
        let k = &mut self.0;
        k[0] = load(key, 0);
        k[1] = load(key, 16);
        macro_rules! pair {
            ($i:literal, $rcon:literal) => {
                let word = _mm_shuffle_epi32::<0xff>(_mm_aeskeygenassist_si128::<$rcon>(k[$i - 1]));
                k[$i] = mix(k[$i - 2], word);
                if $i < 14 {
                    let word = _mm_shuffle_epi32::<0xaa>(_mm_aeskeygenassist_si128::<0>(k[$i]));
                    k[$i + 1] = mix(k[$i - 1], word);
                }
            };
        }
        pair!(2, 0x01);
        pair!(4, 0x02);
        pair!(6, 0x04);
        pair!(8, 0x08);
        pair!(10, 0x10);
        pair!(12, 0x20);
        let word = _mm_shuffle_epi32::<0xff>(_mm_aeskeygenassist_si128::<0x40>(k[13]));
        k[14] = mix(k[12], word);
        if decrypt {
            k.reverse();
            for key in &mut k[1..14] {
                *key = _mm_aesimc_si128(*key);
            }
        }
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        for key in &mut self.0 {
            // SAFETY: `key` is a valid, aligned place we own, and SSE2 is part of every x86-64 CPU.
            unsafe { core::ptr::write_volatile(key, _mm_setzero_si128()) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// AES-256-IGE over the whole blocks of `data`, advanced one AES round at a time.
struct Ige<'a, const DECRYPT: bool> {
    data: &'a mut [u8],
    keys: &'a Keys,
    /// Where the block now in `state` came from.
    at: usize,
    state: __m128i,
    input: __m128i,
    input_before: __m128i,
}

impl<'a, const DECRYPT: bool> Ige<'a, DECRYPT> {
    /// `data` holds at least one block.
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn new(data: &'a mut [u8], keys: &'a Keys, iv: &[u8; 32]) -> Self {
        let (cipher, plain) = (load(iv, 0), load(iv, 16));
        let (input_before, output_before) = if DECRYPT { (cipher, plain) } else { (plain, cipher) };
        let input = load(data, 0);
        let state = _mm_xor_si128(_mm_xor_si128(input, output_before), keys.0[0]);
        Self { data, keys, at: 0, state, input, input_before }
    }

    /// Whole blocks not finished yet.
    #[inline]
    fn left(&self) -> usize {
        (self.data.len() - self.at) / 16
    }

    /// Round `r` of 1 to 13.
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn middle_round(&mut self, r: usize) {
        self.state = if DECRYPT {
            _mm_aesdec_si128(self.state, self.keys.0[r])
        } else {
            _mm_aesenc_si128(self.state, self.keys.0[r])
        };
    }

    /// Round 14: writes the block and starts the next one.
    ///
    /// The last round ends by XORing its key. Everything between two blocks is an XOR too, so it
    /// goes into that key: the round's result is already the state of the next block, and the
    /// chain from block to block is the 14 rounds and nothing else.
    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn last_round(&mut self) {
        let first_key = self.keys.0[0];
        let next = if self.left() > 1 {
            _mm_xor_si128(load(self.data, self.at + 16), first_key)
        } else {
            _mm_setzero_si128()
        };
        let key = _mm_xor_si128(_mm_xor_si128(self.keys.0[14], self.input_before), next);
        self.state = if DECRYPT {
            _mm_aesdeclast_si128(self.state, key)
        } else {
            _mm_aesenclast_si128(self.state, key)
        };
        store(self.data, self.at, _mm_xor_si128(self.state, next));
        self.input_before = self.input;
        self.input = _mm_xor_si128(next, first_key);
        self.at += 16;
    }

    #[target_feature(enable = "aes")]
    unsafe fn run(&mut self, blocks: usize) {
        for _ in 0..blocks {
            for r in 1..14 {
                self.middle_round(r);
            }
            self.last_round();
        }
    }
}

/// The bytes a hash loop reads, and the work it does between its own instructions.
trait Beside {
    fn bytes(&self) -> &[u8];
    /// # Safety
    /// The CPU has AES instructions.
    unsafe fn middle_round(&mut self, r: usize);
    /// # Safety
    /// The CPU has AES instructions.
    unsafe fn last_round(&mut self);
}

/// Only hashing.
impl Beside for &[u8] {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        self
    }
    #[inline(always)]
    unsafe fn middle_round(&mut self, _: usize) {}
    #[inline(always)]
    unsafe fn last_round(&mut self) {}
}

/// Four AES blocks are decrypted while one hash block is hashed.
impl Beside for Ige<'_, true> {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        self.data
    }
    #[inline(always)]
    unsafe fn middle_round(&mut self, r: usize) {
        Ige::middle_round(self, r)
    }
    #[inline(always)]
    unsafe fn last_round(&mut self) {
        Ige::last_round(self)
    }
}

/// SHA-256's message words plus constants, for two blocks at once: each vector holds four words of
/// the first block, then the same four of the second.
struct Schedule {
    w: [__m256i; 4],
    wk: [[u32; 8]; 16],
}

impl Schedule {
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn new(first: &[u8], second: &[u8]) -> Self {
        let swap = _mm256_broadcastsi128_si256(_mm_set_epi64x(0x0c0d0e0f08090a0b, 0x0405060700010203));
        let mut s = Self { w: [_mm256_setzero_si256(); 4], wk: [[0; 8]; 16] };
        for i in 0..4 {
            let words = _mm256_set_m128i(load(second, 16 * i), load(first, 16 * i));
            s.w[i] = _mm256_shuffle_epi8(words, swap);
            s.add_constants(i, s.w[i]);
        }
        s
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn add_constants(&mut self, i: usize, words: __m256i) {
        let sum = _mm256_add_epi32(words, _mm256_broadcastsi128_si256(constants(i)));
        let place: &mut [u32; 8] = &mut self.wk[i];
        _mm256_storeu_si256(place.as_mut_ptr().cast(), sum);
    }

    /// Words `4 * i..4 * i + 4`, from the 16 before them.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn extend(&mut self, i: usize) {
        /// sigma1 of a word that sits twice in each 64-bit lane: there a 64-bit shift leaves the
        /// 32-bit rotation in the low half.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn sigma1(v: __m256i) -> __m256i {
            let rotated = _mm256_xor_si256(_mm256_srli_epi64::<17>(v), _mm256_srli_epi64::<19>(v));
            _mm256_xor_si256(rotated, _mm256_srli_epi32::<10>(v))
        }
        let [a, b, c, d] = self.w;
        let v = _mm256_alignr_epi8::<4>(b, a);
        let rotate7 = _mm256_or_si256(_mm256_srli_epi32::<7>(v), _mm256_slli_epi32::<25>(v));
        let rotate18 = _mm256_or_si256(_mm256_srli_epi32::<18>(v), _mm256_slli_epi32::<14>(v));
        let sigma0 = _mm256_xor_si256(_mm256_xor_si256(rotate7, rotate18), _mm256_srli_epi32::<3>(v));
        let sum = _mm256_add_epi32(_mm256_add_epi32(a, sigma0), _mm256_alignr_epi8::<4>(d, c));

        // sigma1 of the last two old words finishes the first two new ones, which finish the rest.
        let low = _mm256_set_epi64x(0, -1, 0, -1);
        let s = _mm256_shuffle_epi32::<0b00_00_10_00>(sigma1(_mm256_shuffle_epi32::<0b11_11_10_10>(d)));
        let sum = _mm256_add_epi32(sum, _mm256_and_si256(s, low));
        let s = _mm256_shuffle_epi32::<0b10_00_00_00>(sigma1(_mm256_shuffle_epi32::<0b01_01_00_00>(sum)));
        let sum = _mm256_add_epi32(sum, _mm256_andnot_si256(low, s));

        self.w = [b, c, d, sum];
        self.add_constants(i, sum);
    }
}

/// The 64 rounds for one of the two blocks in `words`. The first block's rounds also extend the
/// schedule, for both blocks, so the second must come after it.
#[inline]
#[target_feature(enable = "aes,avx2,bmi1,bmi2")]
unsafe fn rounds_avx2<const SECOND: bool, B: Beside>(state: &mut [u32; 8], words: &mut Schedule, beside: &mut B) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for sixteen in 0..4 {
        macro_rules! round {
            ($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident, $four:literal $one:literal) => {
                let wk = words.wk[4 * sixteen + $four][if SECOND { 4 } else { 0 } + $one];
                let sum1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let t = $h.wrapping_add(wk).wrapping_add(sum1).wrapping_add($e & $f).wrapping_add(!$e & $g);
                $d = $d.wrapping_add(t);
                let sum0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let majority = (($a ^ $b) & ($b ^ $c)) ^ $b;
                $h = t.wrapping_add(sum0).wrapping_add(majority);
            };
        }
        macro_rules! four {
            ($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident, $four:literal) => {
                round!($a $b $c $d $e $f $g $h, $four 0);
                beside.middle_round(4 * $four + 1);
                if !SECOND && sixteen < 3 {
                    words.extend(4 * sixteen + 4 + $four);
                }
                round!($h $a $b $c $d $e $f $g, $four 1);
                if $four < 3 {
                    beside.middle_round(4 * $four + 2);
                } else {
                    beside.last_round();
                }
                round!($g $h $a $b $c $d $e $f, $four 2);
                if $four < 3 {
                    beside.middle_round(4 * $four + 3);
                }
                round!($f $g $h $a $b $c $d $e, $four 3);
                if $four < 3 {
                    beside.middle_round(4 * $four + 4);
                }
            };
        }
        four!(a b c d e f g h, 0);
        four!(e f g h a b c d, 1);
        four!(a b c d e f g h, 2);
        four!(e f g h a b c d, 3);
    }
    for (old, new) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *old = old.wrapping_add(new);
    }
}

#[target_feature(enable = "aes,avx2,bmi1,bmi2")]
unsafe fn block_avx2<B: Beside>(state: &mut [u32; 8], block: &[u8; 64], beside: &mut B) {
    let mut words = Schedule::new(block, block);
    rounds_avx2::<false, B>(state, &mut words, beside);
}

#[target_feature(enable = "aes,avx2,bmi1,bmi2")]
unsafe fn blocks_avx2<B: Beside>(state: &mut [u32; 8], beside: &mut B, mut from: usize, mut blocks: usize) {
    while blocks > 0 {
        let now = blocks.min(2);
        let bytes = &beside.bytes()[from..from + 64 * now];
        let mut words = Schedule::new(bytes, &bytes[64 * (now - 1)..]);
        rounds_avx2::<false, B>(state, &mut words, beside);
        if now == 2 {
            rounds_avx2::<true, B>(state, &mut words, beside);
        }
        from += 64 * now;
        blocks -= now;
    }
}

/// The two halves of the state in the order the SHA instructions want.
struct NiState {
    abef: __m128i,
    cdgh: __m128i,
}

impl NiState {
    #[inline]
    #[target_feature(enable = "sse4.1,ssse3")]
    unsafe fn new(state: &[u32; 8]) -> Self {
        let [a, b, c, d, e, f, g, h] = state.map(|word| word as i32);
        Self { abef: _mm_set_epi32(a, b, e, f), cdgh: _mm_set_epi32(c, d, g, h) }
    }

    #[inline]
    #[target_feature(enable = "sse4.1,ssse3")]
    unsafe fn save(self, state: &mut [u32; 8]) {
        let word = |v: i32| v as u32;
        *state = [
            word(_mm_extract_epi32::<3>(self.abef)),
            word(_mm_extract_epi32::<2>(self.abef)),
            word(_mm_extract_epi32::<3>(self.cdgh)),
            word(_mm_extract_epi32::<2>(self.cdgh)),
            word(_mm_extract_epi32::<1>(self.abef)),
            word(_mm_extract_epi32::<0>(self.abef)),
            word(_mm_extract_epi32::<1>(self.cdgh)),
            word(_mm_extract_epi32::<0>(self.cdgh)),
        ];
    }

    #[inline]
    #[target_feature(enable = "aes,sha,sse4.1,ssse3")]
    unsafe fn block<B: Beside>(&mut self, mut w: [__m128i; 4], beside: &mut B) {
        let (abef, cdgh) = (self.abef, self.cdgh);
        for i in 0..16 {
            if i >= 4 {
                let [a, b, c, d] = w;
                let sum = _mm_add_epi32(_mm_sha256msg1_epu32(a, b), _mm_alignr_epi8::<4>(d, c));
                w = [b, c, d, _mm_sha256msg2_epu32(sum, d)];
            }
            let wk = _mm_add_epi32(w[i.min(3)], constants(i));
            self.cdgh = _mm_sha256rnds2_epu32(self.cdgh, self.abef, wk);
            self.abef = _mm_sha256rnds2_epu32(self.abef, self.cdgh, _mm_shuffle_epi32::<0b11_10>(wk));

            // Four of these steps carry one AES block: rounds 1 to 4, 5 to 8, 9 to 12, 13 and 14.
            let r = 4 * (i % 4) + 1;
            beside.middle_round(r);
            if r < 13 {
                beside.middle_round(r + 1);
                beside.middle_round(r + 2);
                beside.middle_round(r + 3);
            } else {
                beside.last_round();
            }
        }
        self.abef = _mm_add_epi32(self.abef, abef);
        self.cdgh = _mm_add_epi32(self.cdgh, cdgh);
    }
}

#[inline]
#[target_feature(enable = "ssse3")]
unsafe fn words(block: &[u8]) -> [__m128i; 4] {
    let swap = _mm_set_epi64x(0x0c0d0e0f08090a0b, 0x0405060700010203);
    [
        _mm_shuffle_epi8(load(block, 0), swap),
        _mm_shuffle_epi8(load(block, 16), swap),
        _mm_shuffle_epi8(load(block, 32), swap),
        _mm_shuffle_epi8(load(block, 48), swap),
    ]
}

#[target_feature(enable = "aes,sha,sse4.1,ssse3")]
unsafe fn block_ni<B: Beside>(state: &mut [u32; 8], block: &[u8; 64], beside: &mut B) {
    let mut ni = NiState::new(state);
    ni.block(words(block), beside);
    ni.save(state);
}

#[target_feature(enable = "aes,sha,sse4.1,ssse3")]
unsafe fn blocks_ni<B: Beside>(state: &mut [u32; 8], beside: &mut B, from: usize, blocks: usize) {
    let mut ni = NiState::new(state);
    for i in 0..blocks {
        let w = words(&beside.bytes()[from + 64 * i..from + 64 * i + 64]);
        ni.block(w, beside);
    }
    ni.save(state);
}

/// Which SHA-256 code the CPU can run. Both need AES instructions as well.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sha {
    /// SHA instructions.
    Ni,
    /// AVX2 for the schedule, BMI for the rounds.
    Avx2,
}

impl Sha {
    fn available(self) -> bool {
        is_x86_feature_detected!("aes")
            && match self {
                Sha::Ni => {
                    is_x86_feature_detected!("sha")
                        && is_x86_feature_detected!("sse4.1")
                        && is_x86_feature_detected!("ssse3")
                }
                Sha::Avx2 => {
                    is_x86_feature_detected!("avx2")
                        && is_x86_feature_detected!("bmi1")
                        && is_x86_feature_detected!("bmi2")
                }
            }
    }

    fn detect() -> Option<Self> {
        [Sha::Ni, Sha::Avx2].into_iter().find(|sha| sha.available())
    }

    /// Hashes one block that isn't part of `beside`'s bytes.
    ///
    /// # Safety
    /// `self` is available, here and in the functions below.
    unsafe fn block<B: Beside>(self, state: &mut [u32; 8], block: &[u8; 64], beside: &mut B) {
        match self {
            Sha::Ni => block_ni(state, block, beside),
            Sha::Avx2 => block_avx2(state, block, beside),
        }
    }

    /// Hashes `blocks` blocks of `beside`'s bytes, starting at `from`.
    unsafe fn blocks<B: Beside>(self, state: &mut [u32; 8], beside: &mut B, from: usize, blocks: usize) {
        match self {
            Sha::Ni => blocks_ni(state, beside, from, blocks),
            Sha::Avx2 => blocks_avx2(state, beside, from, blocks),
        }
    }

    /// Hashes `rest`, the end of a message of `total` bytes, and returns the digest.
    unsafe fn finish(self, mut state: [u32; 8], rest: &[u8], total: usize) -> [u8; 32] {
        let (pairs, tail) = rest.split_at(rest.len() / 128 * 128);
        self.blocks(&mut state, &mut &*pairs, 0, pairs.len() / 64);
        let mut end = [0u8; 192];
        end[..tail.len()].copy_from_slice(tail);
        end[tail.len()] = 0x80;
        let blocks = (tail.len() + 9).div_ceil(64);
        end[64 * blocks - 8..64 * blocks].copy_from_slice(&(8 * total as u64).to_be_bytes());
        self.blocks(&mut state, &mut &end[..], 0, blocks);
        digest(&state)
    }

    unsafe fn sha256(self, prefix: &[u8; 32], data: &[u8]) -> [u8; 32] {
        let (head, rest) = data.split_at(data.len().min(96));
        let mut first = [0u8; 128];
        first[..32].copy_from_slice(prefix);
        first[32..32 + head.len()].copy_from_slice(head);
        let mut state = H;
        if head.len() < 96 {
            return self.finish(state, &first[..32 + head.len()], 32 + data.len());
        }
        self.blocks(&mut state, &mut &first[..], 0, 2);
        self.finish(state, rest, 32 + data.len())
    }

    /// As [`ige256_decrypt_sha256`]. `data` holds at least two blocks.
    unsafe fn decrypt_sha256(self, data: &mut [u8], key: &[u8; 32], iv: &[u8; 32], prefix: &[u8; 32]) -> [u8; 32] {
        let mut keys = Keys::zero();
        keys.expand(key, true);
        let mut ige = Ige::<true>::new(data, &keys, iv);
        let mut state = H;

        ige.run(2);
        let mut first = [0u8; 64];
        first[..32].copy_from_slice(prefix);
        first[32..].copy_from_slice(&ige.data[..32]);
        if ige.left() >= 4 {
            self.block(&mut state, &first, &mut ige);
        } else {
            self.block(&mut state, &first, &mut &[][..]);
        }

        // Each hash block decrypts 4 AES blocks, 64 bytes, so decryption keeps its lead over the
        // hash: one hash block, or two when they are hashed in pairs.
        let mut hashed = 32;
        if self == Sha::Ni {
            let blocks = ige.left() / 4;
            self.blocks(&mut state, &mut ige, hashed, blocks);
            hashed += 64 * blocks;
        } else {
            if ige.left() >= 12 {
                ige.run(4);
                let blocks = ige.left() / 8 * 2;
                self.blocks(&mut state, &mut ige, hashed, blocks);
                hashed += 64 * blocks;
            }
            while ige.left() >= 4 {
                self.blocks(&mut state, &mut ige, hashed, 1);
                hashed += 64;
            }
        }
        ige.run(ige.left());
        self.finish(state, &data[hashed..], 32 + data.len())
    }
}

fn digest(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (bytes, word) in out.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// AES-256-IGE over the whole blocks of `data`; false, with `data` untouched, if the CPU can't.
pub(crate) fn ige256<const DECRYPT: bool>(data: &mut [u8], key: &[u8; 32], iv: &[u8; 32]) -> bool {
    if !is_x86_feature_detected!("aes") {
        return false;
    }
    if data.len() >= 16 {
        let mut keys = Keys::zero();
        // SAFETY: the CPU has AES instructions, checked above.
        unsafe {
            keys.expand(key, DECRYPT);
            let mut ige = Ige::<DECRYPT>::new(data, &keys, iv);
            ige.run(ige.left());
        }
    }
    true
}

/// SHA-256 of `prefix || data`. None on a CPU with SHA instructions too: `sha2` uses those.
pub(crate) fn sha256(prefix: &[u8; 32], data: &[u8]) -> Option<[u8; 32]> {
    match Sha::detect() {
        // SAFETY: `detect` found it available.
        Some(Sha::Avx2) => Some(unsafe { Sha::Avx2.sha256(prefix, data) }),
        _ => None,
    }
}

/// SHA-256 of two 52-byte messages. None as in [`sha256`].
pub(crate) fn sha256_two(messages: [&[u8; 52]; 2]) -> Option<[[u8; 32]; 2]> {
    if Sha::detect() != Some(Sha::Avx2) {
        return None;
    }
    let [first, second] = messages.map(|message| {
        let mut block = [0u8; 64];
        block[..52].copy_from_slice(message);
        block[52] = 0x80;
        block[56..].copy_from_slice(&(8 * 52u64).to_be_bytes());
        block
    });
    let mut states = [H; 2];
    // SAFETY: `detect` found AVX2, BMI1, BMI2 and AES.
    unsafe { two_avx2(&mut states, &first, &second) };
    Some(states.map(|state| digest(&state)))
}

#[target_feature(enable = "aes,avx2,bmi1,bmi2")]
unsafe fn two_avx2(states: &mut [[u32; 8]; 2], first: &[u8; 64], second: &[u8; 64]) {
    let mut words = Schedule::new(first, second);
    rounds_avx2::<false, &[u8]>(&mut states[0], &mut words, &mut &[][..]);
    rounds_avx2::<true, &[u8]>(&mut states[1], &mut words, &mut &[][..]);
}

/// Decrypts `data`, whole blocks, in place and returns the SHA-256 of `prefix || plaintext`, both in
/// one loop. None, with `data` untouched, if the CPU can't or `data` is under two blocks.
pub(crate) fn ige256_decrypt_sha256(
    data: &mut [u8],
    key: &[u8; 32],
    iv: &[u8; 32],
    prefix: &[u8; 32],
) -> Option<[u8; 32]> {
    if data.len() < 32 {
        return None;
    }
    let sha = Sha::detect()?;
    // SAFETY: `detect` found it available.
    Some(unsafe { sha.decrypt_sha256(data, key, iv, prefix) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn bytes(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i + seed) * 167 + (i >> 8) * 13) as u8).collect()
    }

    /// Every SHA path this CPU has, not only the one `detect` picks.
    fn paths() -> impl Iterator<Item = Sha> {
        [Sha::Ni, Sha::Avx2].into_iter().filter(|sha| sha.available())
    }

    #[test]
    fn sha256_matches_sha2() {
        for sha in paths() {
            for len in 0..700 {
                let (prefix, data) = (bytes(32, 5).try_into().unwrap(), bytes(len, len));
                let want: [u8; 32] = Sha256::new().chain_update(prefix).chain_update(&data).finalize().into();
                // SAFETY: `paths` found it available.
                assert_eq!(unsafe { sha.sha256(&prefix, &data) }, want, "{sha:?}, {len} bytes");
            }
        }
    }

    #[test]
    fn decrypt_sha256_matches_each_step_alone() {
        let (key, iv): ([u8; 32], [u8; 32]) = (bytes(32, 1).try_into().unwrap(), bytes(32, 2).try_into().unwrap());
        let prefix = bytes(32, 3).try_into().unwrap();
        for sha in paths() {
            for blocks in 2..200 {
                let plain = bytes(16 * blocks, blocks);
                let mut data = plain.clone();
                assert!(ige256::<false>(&mut data, &key, &iv));
                // SAFETY: `paths` found it available.
                let digest = unsafe { sha.decrypt_sha256(&mut data, &key, &iv, &prefix) };
                assert!(data == plain, "{sha:?}, {blocks} blocks");
                let want: [u8; 32] = Sha256::new().chain_update(prefix).chain_update(&plain).finalize().into();
                assert_eq!(digest, want, "{sha:?}, {blocks} blocks");
            }
        }
    }
}

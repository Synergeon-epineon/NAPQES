//! Several one-block HMAC-SHA256 computations at once.
//!
//! Every derivation in the v8 schedule is an HMAC of a message of at most 55
//! bytes under one key whose inner and outer pad blocks are already absorbed
//! ([`crate::HmacKey`]). Each such HMAC is two SHA-256 compressions, the second
//! depending on the first, and the derivations of one message are independent
//! of each other. Computing several side by side keeps the CPU busy while one
//! compression waits on the previous one, and on x86-64 without SHA-NI it lets
//! AVX2 run eight compressions in the eight 32-bit lanes of a vector register.
//!
//! The functions here compute plain SHA-256 (FIPS 180-4) and return exactly what
//! [`crate::HmacKey`]'s one-at-a-time path returns. Which kernel runs is decided
//! from the CPU at run time:
//!
//! * aarch64 with the SHA-256 instructions: 2, 4 or 8 compressions interleaved;
//! * x86-64 with AVX2 and without SHA-NI: 8 compressions in one AVX2 register
//!   (with SHA-NI the one-at-a-time path, which uses SHA-NI, is kept);
//! * anything else, or the `soft_sha` feature: no kernel, and callers use the
//!   one-at-a-time path.
//!
//! No branch or memory index depends on key or data values.

/// SHA-256 round constants (FIPS 180-4, 4.2.2).
#[allow(dead_code)]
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

/// Second-block message words 8..15 of an HMAC outer hash: the 32-byte inner
/// digest is followed by the `0x80` padding byte and the bit length
/// `(64 + 32) * 8`.
#[allow(dead_code)]
const OUTER_PAD_BITS: u32 = (64 + 32) * 8;

/// Most derivations handed to a kernel in one call.
pub(crate) const MAX_LANES: usize = 8;

/// Whether a multi-lane kernel exists on this CPU.
#[inline]
pub(crate) fn available() -> bool {
    #[cfg(all(target_arch = "aarch64", not(feature = "soft_sha")))]
    {
        return std::arch::is_aarch64_feature_detected!("sha2");
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "soft_sha")))]
    {
        return std::arch::is_x86_feature_detected!("avx2") && !std::arch::is_x86_feature_detected!("sha");
    }
    #[allow(unreachable_code)]
    false
}

/// `out[j] = H(opad_state; H(ipad_state; blocks[j]) || padding)` for every `j`,
/// where `blocks[j]` is an already padded 64-byte inner block. Returns `false`,
/// leaving `out` untouched, when [`available`] is false. Every call with
/// `available() == true` fills all of `out`.
pub(crate) fn one_block_hmacs(
    ipad: &[u32; 8],
    opad: &[u32; 8],
    blocks: &[[u8; 64]],
    out: &mut [[u8; 32]],
) -> bool {
    assert_eq!(blocks.len(), out.len(), "one_block_hmacs: blocks and out differ in length");
    if !available() {
        return false;
    }
    #[cfg(all(target_arch = "aarch64", not(feature = "soft_sha")))]
    {
        let mut i = 0;
        while i < blocks.len() {
            let left = blocks.len() - i;
            // SAFETY: `available()` confirmed the SHA-256 instructions.
            unsafe {
                if left >= 8 {
                    arm::hmac_n::<8>(ipad, opad, blocks[i..i + 8].try_into().unwrap(), (&mut out[i..i + 8]).try_into().unwrap());
                    i += 8;
                } else if left >= 4 {
                    arm::hmac_n::<4>(ipad, opad, blocks[i..i + 4].try_into().unwrap(), (&mut out[i..i + 4]).try_into().unwrap());
                    i += 4;
                } else if left >= 2 {
                    arm::hmac_n::<2>(ipad, opad, blocks[i..i + 2].try_into().unwrap(), (&mut out[i..i + 2]).try_into().unwrap());
                    i += 2;
                } else {
                    // A single HMAC is faster through sha2's own routine.
                    out[i] = one_scalar(ipad, opad, &blocks[i]);
                    i += 1;
                }
            }
        }
        return true;
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "soft_sha")))]
    {
        for (b, o) in blocks.chunks(8).zip(out.chunks_mut(8)) {
            if b.len() == 1 {
                // One AVX2 call costs about two one-at-a-time HMACs.
                o[0] = one_scalar(ipad, opad, &b[0]);
                continue;
            }
            let mut lanes = [[0u8; 64]; 8];
            lanes[..b.len()].copy_from_slice(b);
            let mut res = [[0u8; 32]; 8];
            // SAFETY: `available()` confirmed AVX2.
            unsafe { avx2::hmac8(ipad, opad, &lanes, &mut res) };
            o.copy_from_slice(&res[..o.len()]);
        }
        return true;
    }
    #[allow(unreachable_code)]
    {
        let _ = (ipad, opad);
        false
    }
}

/// One one-block HMAC through `sha2::compress256`, the routine
/// [`crate::HmacKey`] uses when no kernel applies.
#[allow(dead_code)]
fn one_scalar(ipad: &[u32; 8], opad: &[u32; 8], block: &[u8; 64]) -> [u8; 32] {
    let mut st = *ipad;
    sha2::compress256(&mut st, &[(*block).into()]);
    let mut ob = [0u8; 64];
    for (j, w) in st.iter().enumerate() {
        ob[4 * j..4 * j + 4].copy_from_slice(&w.to_be_bytes());
    }
    ob[32] = 0x80;
    ob[56..].copy_from_slice(&u64::from(OUTER_PAD_BITS).to_be_bytes());
    let mut st = *opad;
    sha2::compress256(&mut st, &[ob.into()]);
    let mut out = [0u8; 32];
    for (j, w) in st.iter().enumerate() {
        out[4 * j..4 * j + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

#[cfg(all(target_arch = "aarch64", not(feature = "soft_sha")))]
mod arm {
    use super::{K, OUTER_PAD_BITS};
    use core::arch::aarch64::*;

    /// 64 rounds on `N` independent states, four rounds per SHA256H/SHA256H2
    /// pair, with the message schedule extended by SHA256SU0/SU1 in place.
    macro_rules! rounds {
        ($n:expr, $a:ident, $e:ident, $m:ident) => {
            for t in 0..16 {
                let k = vld1q_u32(K.as_ptr().add(4 * t));
                for j in 0..$n {
                    let wk = vaddq_u32($m[j][t % 4], k);
                    let a_prev = $a[j];
                    $a[j] = vsha256hq_u32($a[j], $e[j], wk);
                    $e[j] = vsha256h2q_u32($e[j], a_prev, wk);
                    if t < 12 {
                        $m[j][t % 4] = vsha256su1q_u32(
                            vsha256su0q_u32($m[j][t % 4], $m[j][(t + 1) % 4]),
                            $m[j][(t + 2) % 4],
                            $m[j][(t + 3) % 4],
                        );
                    }
                }
            }
        };
    }

    /// `N` one-block HMACs. The inner digest stays in registers and becomes the
    /// first eight message words of the outer block.
    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn hmac_n<const N: usize>(
        ipad: &[u32; 8],
        opad: &[u32; 8],
        blocks: &[[u8; 64]; N],
        out: &mut [[u8; 32]; N],
    ) {
        let (ia, ie) = (vld1q_u32(ipad.as_ptr()), vld1q_u32(ipad.as_ptr().add(4)));
        let (oa, oe) = (vld1q_u32(opad.as_ptr()), vld1q_u32(opad.as_ptr().add(4)));
        let mut a = [ia; N];
        let mut e = [ie; N];
        let mut m = [[vdupq_n_u32(0); 4]; N];
        for j in 0..N {
            for i in 0..4 {
                m[j][i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks[j].as_ptr().add(16 * i))));
            }
        }
        rounds!(N, a, e, m);
        let pad_hi: [u32; 4] = [0x8000_0000, 0, 0, 0];
        let pad_lo: [u32; 4] = [0, 0, 0, OUTER_PAD_BITS];
        let (p2, p3) = (vld1q_u32(pad_hi.as_ptr()), vld1q_u32(pad_lo.as_ptr()));
        for j in 0..N {
            m[j] = [vaddq_u32(a[j], ia), vaddq_u32(e[j], ie), p2, p3];
            a[j] = oa;
            e[j] = oe;
        }
        rounds!(N, a, e, m);
        for j in 0..N {
            vst1q_u8(out[j].as_mut_ptr(), vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(a[j], oa))));
            vst1q_u8(out[j].as_mut_ptr().add(16), vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(e[j], oe))));
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "soft_sha")))]
mod avx2 {
    use super::{K, OUTER_PAD_BITS};
    use core::arch::x86_64::*;

    macro_rules! rotr {
        ($x:expr, $n:literal) => {
            _mm256_or_si256(_mm256_srli_epi32::<$n>($x), _mm256_slli_epi32::<{ 32 - $n }>($x))
        };
    }

    /// One SHA-256 compression in each of the eight 32-bit lanes. `s` holds
    /// state word `i` of every lane in `s[i]`, `w` message word `t` in `w[t]`.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn compress8(s: &mut [__m256i; 8], w: &mut [__m256i; 16]) {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
        for t in 0..64 {
            let wt = if t < 16 {
                w[t]
            } else {
                let w15 = w[(t + 1) % 16];
                let w2 = w[(t + 14) % 16];
                let s0 = _mm256_xor_si256(_mm256_xor_si256(rotr!(w15, 7), rotr!(w15, 18)), _mm256_srli_epi32::<3>(w15));
                let s1 = _mm256_xor_si256(_mm256_xor_si256(rotr!(w2, 17), rotr!(w2, 19)), _mm256_srli_epi32::<10>(w2));
                let v = _mm256_add_epi32(_mm256_add_epi32(w[t % 16], s0), _mm256_add_epi32(w[(t + 9) % 16], s1));
                w[t % 16] = v;
                v
            };
            let s1 = _mm256_xor_si256(_mm256_xor_si256(rotr!(e, 6), rotr!(e, 11)), rotr!(e, 25));
            let ch = _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g));
            let t1 = _mm256_add_epi32(
                _mm256_add_epi32(_mm256_add_epi32(h, s1), _mm256_add_epi32(ch, _mm256_set1_epi32(K[t] as i32))),
                wt,
            );
            let s0 = _mm256_xor_si256(_mm256_xor_si256(rotr!(a, 2), rotr!(a, 13)), rotr!(a, 22));
            let maj = _mm256_or_si256(_mm256_and_si256(a, b), _mm256_and_si256(c, _mm256_or_si256(a, b)));
            let t2 = _mm256_add_epi32(s0, maj);
            h = g;
            g = f;
            f = e;
            e = _mm256_add_epi32(d, t1);
            d = c;
            c = b;
            b = a;
            a = _mm256_add_epi32(t1, t2);
        }
        let new = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            s[i] = _mm256_add_epi32(s[i], new[i]);
        }
    }

    /// Eight one-block HMACs, one per lane.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hmac8(ipad: &[u32; 8], opad: &[u32; 8], blocks: &[[u8; 64]; 8], out: &mut [[u8; 32]; 8]) {
        let mut w = [_mm256_setzero_si256(); 16];
        for (t, wt) in w.iter_mut().enumerate() {
            let word = |j: usize| {
                u32::from_be_bytes([blocks[j][4 * t], blocks[j][4 * t + 1], blocks[j][4 * t + 2], blocks[j][4 * t + 3]]) as i32
            };
            *wt = _mm256_setr_epi32(word(0), word(1), word(2), word(3), word(4), word(5), word(6), word(7));
        }
        let mut s = [_mm256_setzero_si256(); 8];
        for i in 0..8 {
            s[i] = _mm256_set1_epi32(ipad[i] as i32);
        }
        compress8(&mut s, &mut w);
        // Outer block: the inner digest words are already one per lane.
        w[..8].copy_from_slice(&s);
        w[8] = _mm256_set1_epi32(0x8000_0000u32 as i32);
        for wi in w[9..15].iter_mut() {
            *wi = _mm256_setzero_si256();
        }
        w[15] = _mm256_set1_epi32(OUTER_PAD_BITS as i32);
        for i in 0..8 {
            s[i] = _mm256_set1_epi32(opad[i] as i32);
        }
        compress8(&mut s, &mut w);
        let mut words = [[0u32; 8]; 8];
        for i in 0..8 {
            _mm256_storeu_si256(words[i].as_mut_ptr() as *mut __m256i, s[i]);
        }
        for (j, o) in out.iter_mut().enumerate() {
            for i in 0..8 {
                o[4 * i..4 * i + 4].copy_from_slice(&words[i][j].to_be_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

    /// SHA-256 states after the inner and outer key blocks of a key of at most 64 bytes.
    fn pads(key: &[u8]) -> ([u32; 8], [u32; 8]) {
        let (mut ki, mut ko) = ([0x36u8; 64], [0x5cu8; 64]);
        for (j, b) in key.iter().enumerate() {
            ki[j] ^= b;
            ko[j] ^= b;
        }
        let (mut i, mut o) = (IV, IV);
        sha2::compress256(&mut i, &[ki.into()]);
        sha2::compress256(&mut o, &[ko.into()]);
        (i, o)
    }

    fn block(data: &[u8]) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..data.len()].copy_from_slice(data);
        b[data.len()] = 0x80;
        b[56..].copy_from_slice(&(((64 + data.len()) as u64) * 8).to_be_bytes());
        b
    }

    /// Every lane of every kernel equals HMAC-SHA256 from the `hmac` crate, for
    /// random keys, all message lengths 0..=55 and every batch size 0..=20.
    #[test]
    fn kernels_match_hmac_crate() {
        let mut rng = StdRng::seed_from_u64(0x4e41_5051_4553);
        let mut checked = 0usize;
        for round in 0..300 {
            let klen = rng.gen_range(0..=64);
            let key: Vec<u8> = (0..klen).map(|_| rng.gen()).collect();
            let (ip, op) = pads(&key);
            let count = round % 21;
            let msgs: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let len = rng.gen_range(0..=55);
                    (0..len).map(|_| rng.gen()).collect()
                })
                .collect();
            let blocks: Vec<[u8; 64]> = msgs.iter().map(|m| block(m)).collect();
            let mut out = vec![[0u8; 32]; count];
            if !one_block_hmacs(&ip, &op, &blocks, &mut out) {
                assert!(!available());
                // No kernel on this CPU: the scalar helper is what callers
                // fall back to elsewhere, so check it instead.
                for (o, b) in out.iter_mut().zip(&blocks) {
                    *o = one_scalar(&ip, &op, b);
                }
            }
            for (m, o) in msgs.iter().zip(&out) {
                let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
                mac.update(m);
                let want: [u8; 32] = mac.finalize().into_bytes().into();
                assert_eq!(&want, o, "key len {}, msg len {}, batch {}", klen, m.len(), count);
                checked += 1;
            }
        }
        assert!(checked > 2500);
    }

    /// RFC 4231 test case 2 (key "Jefe") in every lane of a full batch.
    #[test]
    fn rfc4231_case2_in_every_lane() {
        let (ip, op) = pads(b"Jefe");
        let b = block(b"what do ya want for nothing?");
        let want = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
        ];
        for n in 1..=2 * MAX_LANES {
            let blocks = vec![b; n];
            let mut out = vec![[0u8; 32]; n];
            if !one_block_hmacs(&ip, &op, &blocks, &mut out) {
                out.iter_mut().for_each(|o| *o = one_scalar(&ip, &op, &b));
            }
            assert!(out.iter().all(|o| *o == want), "batch of {}", n);
        }
    }

    /// The AVX2 kernel is selected only on CPUs without SHA-NI, and most CI
    /// machines have SHA-NI, so the tests above would skip it there. This one
    /// calls it directly whenever the CPU has AVX2.
    #[cfg(all(target_arch = "x86_64", not(feature = "soft_sha")))]
    #[test]
    fn avx2_kernel_matches_hmac_crate_when_called_directly() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            eprintln!("no AVX2 on this CPU: AVX2 kernel not checked");
            return;
        }
        let mut rng = StdRng::seed_from_u64(0x4156_5832);
        for _ in 0..400 {
            let klen = rng.gen_range(0..=64);
            let key: Vec<u8> = (0..klen).map(|_| rng.gen()).collect();
            let (ip, op) = pads(&key);
            let msgs: Vec<Vec<u8>> = (0..MAX_LANES)
                .map(|_| {
                    let len = rng.gen_range(0..=55);
                    (0..len).map(|_| rng.gen()).collect()
                })
                .collect();
            let mut blocks = [[0u8; 64]; 8];
            for (b, m) in blocks.iter_mut().zip(&msgs) {
                *b = block(m);
            }
            let mut out = [[0u8; 32]; 8];
            // SAFETY: AVX2 was detected above.
            unsafe { avx2::hmac8(&ip, &op, &blocks, &mut out) };
            for (m, o) in msgs.iter().zip(&out) {
                let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
                mac.update(m);
                let want: [u8; 32] = mac.finalize().into_bytes().into();
                assert_eq!(&want, o, "key len {}, msg len {}", klen, m.len());
            }
        }
    }

    #[test]
    fn kernel_is_used_where_expected() {
        #[cfg(all(target_arch = "aarch64", not(feature = "soft_sha")))]
        assert_eq!(available(), std::arch::is_aarch64_feature_detected!("sha2"));
        #[cfg(all(target_arch = "x86_64", not(feature = "soft_sha")))]
        assert_eq!(
            available(),
            std::arch::is_x86_feature_detected!("avx2") && !std::arch::is_x86_feature_detected!("sha")
        );
        #[cfg(feature = "soft_sha")]
        assert!(!available());
        eprintln!("hmac_lanes kernel available on this CPU: {}", available());
    }
}

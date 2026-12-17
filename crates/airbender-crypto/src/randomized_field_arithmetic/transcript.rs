//! The transcript of a checked loop: what the two challenges are drawn from.
//!
//! The hash is Keccak-256 where the build has the Keccak of the RV64 Earthbender guest
//! (`earthbender_keccak_delegation`: the permutation by that machine's instructions, or by its
//! table call with `keccak_call`), and Blake2s-256 of the build otherwise (software, or the
//! delegation of the RV32 guest).
//!
//! The quotient hint depends on the first challenge, so a run that records the advice of a
//! guest must hash as that guest does. A native run that records for the RV64 guest with Keccak
//! selects `randomized_field_arithmetic_keccak`, which takes Keccak-256 on any target.

use crate::MiniDigest;

#[cfg(any(
    earthbender_keccak_delegation,
    feature = "randomized_field_arithmetic_keccak"
))]
type Hasher = crate::sha3::Keccak256;
#[cfg(not(any(
    earthbender_keccak_delegation,
    feature = "randomized_field_arithmetic_keccak"
)))]
type Hasher = crate::blake2s::Blake2s256;

/// The bytes of `words`, each little-endian, in order
#[cfg(target_endian = "little")]
#[inline(always)]
fn absorb_words(hasher: &mut Hasher, words: &[u64]) {
    // SAFETY: the bytes of initialized `u64`s, which are their little-endian bytes on this
    // target; any address is aligned for `u8`, and the length is that of the words
    let bytes =
        unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), 8 * words.len()) };
    hasher.update(bytes);
}

#[cfg(not(target_endian = "little"))]
fn absorb_words(hasher: &mut Hasher, words: &[u64]) {
    for word in words {
        hasher.update(word.to_le_bytes());
    }
}

/// The transcript of one checked loop. Every absorbed value has a length that the statement
/// fixes (the curve, the pairs, whether there is a witness), so the absorbed bytes parse in one
/// way.
pub(crate) struct Transcript {
    hasher: Hasher,
}

impl Transcript {
    /// A transcript of the statement named `domain`
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(domain);
        Self { hasher }
    }

    /// A transcript that continues the digest `seed`
    pub(crate) fn continued(seed: &[u8; 32]) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(seed);
        Self { hasher }
    }

    /// Absorbs the limbs of field elements, or other words
    #[inline(always)]
    pub(crate) fn absorb(&mut self, words: &[u64]) {
        absorb_words(&mut self.hasher, words);
    }

    /// Absorbs the limbs of field elements
    #[inline(always)]
    pub(crate) fn absorb_elements<const N: usize>(&mut self, elements: &[[u64; N]]) {
        self.absorb(elements.as_flattened());
    }

    /// The digest of what was absorbed
    pub(crate) fn digest(self) -> [u8; 32] {
        let digest = self.hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(AsRef::<[u8]>::as_ref(&digest));
        bytes
    }
}

/// The challenge of a digest, as the limbs of a field element (the Montgomery form of one: the
/// map from the integers below the modulus is a bijection): the low `bits` bits of the digest,
/// little-endian, for a `bits` of at most 256 that keeps the integer below the modulus.
pub(crate) fn challenge<const N: usize>(digest: &[u8; 32], bits: u32) -> [u64; N] {
    assert!(N >= 4 && bits <= 256 && bits > 192);
    let mut limbs = [0u64; N];
    for (limb, bytes) in limbs.iter_mut().zip(digest.chunks_exact(8)) {
        *limb = u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
    }
    if bits < 256 {
        limbs[3] &= u64::MAX >> (256 - bits);
    }
    limbs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges_are_the_low_bits_of_the_digest() {
        let digest: [u8; 32] = core::array::from_fn(|i| 0xff - i as u8);
        let wide: [u64; 6] = challenge(&digest, 256);
        assert_eq!(wide[0], u64::from_le_bytes(digest[..8].try_into().unwrap()));
        assert_eq!(
            wide[3],
            u64::from_le_bytes(digest[24..].try_into().unwrap())
        );
        assert_eq!(&wide[4..], &[0, 0]);
        let narrow: [u64; 4] = challenge(&digest, 253);
        assert_eq!(narrow[..3], wide[..3]);
        assert_eq!(narrow[3], wide[3] & (u64::MAX >> 3));
    }

    #[test]
    fn the_transcript_is_the_hash_of_its_bytes() {
        let mut transcript = Transcript::new(b"domain");
        transcript.absorb(&[1, 2]);
        transcript.absorb_elements(&[[3u64, 4], [5, 6]]);
        let mut bytes = b"domain".to_vec();
        for word in 1u64..=6 {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        let expected = Hasher::digest(&bytes);
        assert_eq!(&transcript.digest()[..], AsRef::<[u8]>::as_ref(&expected));
        let seed = [7u8; 32];
        let mut continued = Transcript::continued(&seed);
        continued.absorb(&[8]);
        let mut bytes = seed.to_vec();
        bytes.extend_from_slice(&8u64.to_le_bytes());
        assert_eq!(
            &continued.digest()[..],
            AsRef::<[u8]>::as_ref(&Hasher::digest(&bytes))
        );
    }
}

//! Algorithms by the fixed numbers and tables they can't do without. Those stay
//! in a program whatever it was written in, also when its names were taken out:
//! in its data, or one by one within its code.
//!
//! A mark says that the code of an algorithm is there, not who uses it.

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use std::{
    collections::{BTreeMap, HashMap},
    sync::LazyLock,
};

/// The numbers of a mark are at most this far apart. In code there is a round of
/// the algorithm between two of them.
const NEAR: usize = 1024;

/// What is looked for. Some only tell apart what others found.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Sign {
    /// Shows this algorithm by itself.
    Is(&'static str),
    Rounds256,
    Rounds512,
    Start224,
    Start256,
    Start384,
    Start512,
    InnerPad,
    OuterPad,
}
use Sign::*;

enum Numbers {
    /// In any order, each at most so far from the others.
    Words(&'static [u32], usize),
    Longs(&'static [u64], usize),
    /// Exactly these.
    Bytes(&'static [u8]),
}
use Numbers::*;

const SIGNS: &[(Sign, Numbers)] = &[
    // FIPS 197: the start of the S-box, and of the tables made from it.
    (Is("AES"), Bytes(b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5")),
    (Is("AES"), Bytes(b"\x52\x09\x6a\xd5\x30\x36\xa5\x38")),
    (
        Is("AES"),
        Words(&[0xc663_63a5, 0xf87c_7c84, 0xee77_7799, 0xf67b_7b8d], NEAR),
    ),
    (
        Is("AES"),
        Words(&[0xa563_63c6, 0x847c_7cf8, 0x9977_77ee, 0x8d7b_7bf6], NEAR),
    ),
    // FIPS 46: the first S-box, by rows, by input, and with its permutation.
    (
        Is("DES"),
        Bytes(&[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7]),
    ),
    (
        Is("DES"),
        Bytes(&[14, 0, 4, 15, 13, 7, 1, 4, 2, 14, 15, 2, 11, 13, 8, 1]),
    ),
    (
        Is("DES"),
        Words(&[0x0208_0800, 0x0008_0000, 0x0200_0002, 0x0208_0802], 16),
    ),
    (
        Is("DES"),
        Words(&[0x0101_0400, 0x0001_0000, 0x0101_0404, 0x0101_0004], 24),
    ),
    // The start of its second S-box, also of bcrypt. It begins with the first
    // digits of pi, but so do the numbers that maps with fast hashes start from.
    (
        Is("Blowfish"),
        Words(&[0x4b7a_70e9, 0xb5b3_2944, 0xdb75_092e, 0xc419_2623], NEAR),
    ),
    (Is("ChaCha"), Bytes(b"expand 32-byte k")),
    (
        Is("Poly1305"),
        Longs(&[0x0fff_fffc_0fff_ffff, 0x0fff_fffc_0fff_fffc], NEAR),
    ),
    (
        Is("Poly1305"),
        Words(&[0x03ff_ff03, 0x03ff_c0ff, 0x03f0_3fff, 0x000f_ffff], NEAR),
    ),
    // RFC 1321 and FIPS 180.
    (
        Is("MD5"),
        Words(&[0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee], NEAR),
    ),
    (
        Is("SHA-1"),
        Words(&[0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6], 8192),
    ),
    (
        Rounds256,
        Words(&[0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5], NEAR),
    ),
    (
        Start224,
        Words(&[0xc105_9ed8, 0x367c_d507, 0x3070_dd17, 0xf70e_5939], NEAR),
    ),
    (
        Start256,
        Words(&[0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a], NEAR),
    ),
    (
        Rounds512,
        Longs(&[0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd], NEAR),
    ),
    (
        Start384,
        Longs(&[0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507], NEAR),
    ),
    (
        Start512,
        Longs(&[0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b], NEAR),
    ),
    // FIPS 202: two of the round constants of Keccak.
    (
        Is("SHA-3"),
        Longs(&[0x8000_0000_8000_8081, 0x8000_0000_0000_808a], NEAR),
    ),
    // RFC 2104: eight of the bytes a key is mixed with.
    (InnerPad, Bytes(&[0x36; 8])),
    (OuterPad, Bytes(&[0x5c; 8])),
    // The same key, from one of the two to the other.
    (OuterPad, Bytes(&[0x6a; 8])),
    // SEC 2: the orders of the curves.
    (
        Is("EC-P-256"),
        Longs(&[0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84], NEAR),
    ),
    (
        Is("EC-P-384"),
        Longs(&[0xecec_196a_ccc5_2973, 0x581a_0db2_48b0_a77a], NEAR),
    ),
    (
        Is("EC-P-521"),
        Longs(&[0xbb6f_b71e_9138_6409, 0x3bb5_c9b8_899c_47ae], NEAR),
    ),
    (
        Is("EC-secp256k1"),
        Longs(&[0xbfd2_5e8c_d036_4141, 0xbaae_dce6_af48_a03b], NEAR),
    ),
    // RFC 8032: the order of the group, in numbers of 64 and of 52 bits.
    // Only signatures count in it, not X25519.
    (
        Is("Ed25519"),
        Longs(&[0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6], NEAR),
    ),
    (
        Is("Ed25519"),
        Longs(&[0x0002_631a_5cf5_d3ed, 0x000d_ea2f_79cd_6581], NEAR),
    ),
    // FIPS 203: powers of 17 modulo 3329.
    (
        Is("ML-KEM"),
        Bytes(&[
            0xc1, 0x06, 0x14, 0x0a, 0xd9, 0x0c, 0x52, 0x0a, 0x76, 0x02, 0x75, 0x02,
        ]),
    ),
    // FIPS 204: powers of 1753 modulo 8380417.
    (Is("ML-DSA"), Words(&[25847, 5_771_523, 7_861_508], NEAR)),
];

/// One algorithm whose code is there.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct Mark {
    /// A name of `algorithms::named`, or `EC-` and a curve.
    pub name: &'static str,
    /// Where in the bytes that were searched.
    pub at: usize,
}

/// The number that was looked for: whose sign it is, and which of its numbers.
type Part = (usize, usize);

struct Search {
    texts: AhoCorasick,
    parts: Vec<Part>,
    /// For numbers that code puts together from pieces.
    values: HashMap<u64, Part>,
}

static SEARCH: LazyLock<Search> = LazyLock::new(|| {
    let (mut texts, mut parts, mut values) = (Vec::new(), Vec::new(), HashMap::new());
    for (sign, (_, numbers)) in SIGNS.iter().enumerate() {
        let mut add = |part: usize, value: u64, little: Vec<u8>| {
            let big = little.iter().rev().copied().collect();
            values.insert(value, (sign, part));
            texts.extend([little, big]);
            parts.extend([(sign, part); 2]);
        };
        match numbers {
            Words(words, _) => {
                for (part, word) in words.iter().enumerate() {
                    add(part, (*word).into(), word.to_le_bytes().to_vec());
                }
            }
            Longs(longs, _) => {
                for (part, long) in longs.iter().enumerate() {
                    add(part, *long, long.to_le_bytes().to_vec());
                }
            }
            Bytes(bytes) => {
                if let Ok(eight) = <[u8; 8]>::try_from(*bytes) {
                    values.insert(u64::from_le_bytes(eight), (sign, 0));
                }
                texts.push(bytes.to_vec());
                parts.push((sign, 0));
            }
        }
    }
    // As fast in a file made to slow it down as in any other.
    let texts = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::DFA))
        .prefilter(false)
        .build(texts)
        .expect("the numbers are fixed and few");
    Search {
        texts,
        parts,
        values,
    }
});

/// Follows the numbers as they come up, from the first to the last.
struct Tracker {
    /// Where each number of each sign was last.
    last: Vec<[Option<usize>; 4]>,
    /// Whether these are numbers that code puts together.
    pieces: bool,
    found: BTreeMap<Sign, Vec<usize>>,
}

/// So many places of one sign are enough to tell who uses it.
const MAX_PLACES: usize = 64;

impl Tracker {
    fn new() -> Self {
        Self {
            last: vec![[None; 4]; SIGNS.len()],
            pieces: false,
            found: BTreeMap::new(),
        }
    }

    fn number(&mut self, (sign, part): Part, at: usize) {
        let (name, numbers) = &SIGNS[sign];
        let (count, near) = match numbers {
            Words(words, near) => (words.len(), *near),
            Longs(longs, near) => (longs.len(), *near),
            Bytes(_) => (1, 0),
        };
        let last = &mut self.last[sign];
        last[part] = Some(at);
        let mut places = [0; 4];
        for (place, last) in places.iter_mut().zip(&last[..count]) {
            match last {
                Some(last) if at - last <= near => *place = *last,
                _ => return,
            }
        }
        let places = &mut places[..count];
        places.sort_unstable();
        // Numbers of 32 bits that are the halves of ones with 64. In a table of
        // their own there are some right behind each other.
        let apart = |pair: &[usize]| (pair[1] - pair[0]).is_multiple_of(8);
        let halves = matches!(numbers, Words(..)) && places.windows(2).all(apart);
        if !self.pieces && halves && matches!(name, Rounds256 | Start224 | Start256) {
            return;
        }
        let found = self.found.entry(*name).or_default();
        if found.len() < MAX_PLACES && found.last() != Some(&places[0]) {
            found.push(places[0]);
        }
    }

    fn marks(mut self) -> Vec<Mark> {
        let mut out = Vec::new();
        let mut add = |name: &'static str, places: &[usize]| {
            out.extend(places.iter().map(|at| Mark { name, at: *at }));
        };
        let has = |sign| self.found.contains_key(&sign);
        // The short and the long digest of each pair differ in how they start.
        let (short256, long256) = (has(Start224), has(Start256) || !has(Start224));
        let (short512, long512) = (has(Start384), has(Start512) || !has(Start384));
        // BLAKE2b starts like SHA-512 and has no such rounds.
        let blake = !has(Rounds512);
        let hmac = has(InnerPad) && has(OuterPad);
        for (sign, places) in std::mem::take(&mut self.found) {
            match sign {
                Is(name) => add(name, &places),
                Rounds256 => {
                    for (is, name) in [(short256, "SHA-224"), (long256, "SHA-256")] {
                        add(name, if is { &places } else { &[] });
                    }
                }
                Rounds512 => {
                    for (is, name) in [(short512, "SHA-384"), (long512, "SHA-512")] {
                        add(name, if is { &places } else { &[] });
                    }
                }
                Start512 if blake => add("BLAKE2b", &places),
                InnerPad if hmac => add("HMAC", &places),
                _ => {}
            }
        }
        out.sort_unstable();
        out
    }
}

/// The marks in a whole file, by name and then by place. `arm64` is where it has
/// code for 64-bit ARM, whose instructions hold a number only in pieces.
pub(super) fn find(bytes: &[u8], arm64: &[std::ops::Range<usize>]) -> Vec<Mark> {
    let mut tracker = Tracker::new();
    for found in SEARCH.texts.find_overlapping_iter(bytes) {
        tracker.number(SEARCH.parts[found.pattern().as_usize()], found.start());
    }
    for range in arm64 {
        // Places have to come in order, so the code is followed by itself.
        tracker.last.fill([None; 4]);
        tracker.pieces = true;
        let code = bytes.get(range.clone()).unwrap_or_default();
        pieces(code, |at, value| {
            if let Some(part) = SEARCH.values.get(&value) {
                tracker.number(*part, range.start + at);
            }
        });
    }
    tracker.marks()
}

/// The numbers that ARM code puts into its registers, after each piece.
fn pieces(code: &[u8], mut each: impl FnMut(usize, u64)) {
    let mut registers = [0_u64; 32];
    for (index, word) in code.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*word);
        // movi, which puts one byte into all of a register for vectors.
        if word & 0xbff8_fc00 == 0x0f00_e400 {
            let byte = word >> 11 & 0xe0 | word >> 5 & 0x1f;
            each(index * 4, u64::from(byte) * 0x0101_0101_0101_0101);
            continue;
        }
        // movn, movz, movk: sf opc 100101 hw imm16 Rd
        if word & 0x1f80_0000 != 0x1280_0000 {
            continue;
        }
        let shift = (word >> 21 & 3) * 16;
        let piece = u64::from(word >> 5 & 0xffff) << shift;
        let register = &mut registers[(word & 31) as usize];
        *register = match word >> 29 & 3 {
            0 => !piece,
            2 => piece,
            3 => *register & !(0xffff << shift) | piece,
            _ => continue,
        };
        if word >> 31 == 0 {
            *register &= 0xffff_ffff;
        }
        each(index * 4, *register);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(bytes: &[u8]) -> Vec<&'static str> {
        let mut names: Vec<_> = find(bytes, &[]).iter().map(|mark| mark.name).collect();
        names.dedup();
        names
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    const ROUNDS: [u32; 4] = [0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5];

    #[test]
    fn a_table_is_found_in_either_order() {
        assert_eq!(names(&words(&ROUNDS)), ["SHA-256"]);
        let turned: Vec<_> = ROUNDS.iter().rev().copied().collect();
        assert_eq!(names(&words(&turned)), ["SHA-256"]);
        let big: Vec<_> = ROUNDS.iter().flat_map(|word| word.to_be_bytes()).collect();
        assert_eq!(names(&big), ["SHA-256"]);
        assert!(names(&words(&ROUNDS[..3])).is_empty());
    }

    #[test]
    fn the_digits_of_pi_are_no_blowfish() {
        // The numbers that the maps of foldhash and ahash start from.
        let pi = words(&[0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344]);
        assert!(names(&pi).is_empty());
    }

    #[test]
    fn numbers_far_apart_are_no_mark() {
        let mut bytes = words(&ROUNDS[..3]);
        bytes.extend([0; NEAR]);
        bytes.extend(words(&ROUNDS[3..]));
        assert!(names(&bytes).is_empty());
    }

    #[test]
    fn digests_are_told_apart_by_how_they_start() {
        let mut bytes = words(&ROUNDS);
        bytes.extend(words(&[0xc105_9ed8, 0x367c_d507, 0x3070_dd17, 0xf70e_5939]));
        assert_eq!(names(&bytes), ["SHA-224"]);
        // The rounds of SHA-512 have those of SHA-256 as their upper halves.
        let longs = [
            0x428a_2f98_d728_ae22_u64,
            0x7137_4491_23ef_65cd,
            0xb5c0_fbcf_ec4d_3b2f,
            0xe9b5_dba5_8189_dbbc,
        ];
        let bytes: Vec<_> = longs.iter().flat_map(|long| long.to_le_bytes()).collect();
        assert_eq!(names(&bytes), ["SHA-512"]);
    }

    #[test]
    fn numbers_in_pieces_are_put_together() {
        let mut code = Vec::new();
        for (register, word) in ROUNDS.iter().enumerate() {
            let register = register as u32;
            // movz w, low; movk w, high, lsl 16
            code.push(0x5280_0000 | (word & 0xffff) << 5 | register);
            code.push(0x72a0_0000 | (word >> 16) << 5 | register);
        }
        let code = words(&code);
        assert!(find(&code, &[]).is_empty());
        let all = 0..code.len();
        assert_eq!(find(&code, &[all])[0].name, "SHA-256");
    }

    #[test]
    fn every_mark_names_a_known_algorithm() {
        for (sign, _) in SIGNS {
            if let Is(name) = sign {
                let curve = name
                    .strip_prefix("EC-")
                    .and_then(super::super::algorithms::curve);
                assert!(curve.is_some() || super::super::algorithms::named(name).is_some());
            }
        }
    }
}

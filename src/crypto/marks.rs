//! Algorithms by the fixed numbers and tables they can't do without. Those stay
//! in a program whatever it was written in, also when its names were taken out:
//! in its data, or one by one within its code.
//!
//! A mark says that the code of an algorithm is there, not who uses it.

use crate::turned;
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use object::{Object, ObjectSection, ObjectSegment, SectionFlags};
use std::{
    cell::OnceCell,
    collections::{BTreeMap, HashMap},
    ops::Range,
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
    Start512Weak,
    Start512Low,
    Stream,
    ChaChaName,
    SalsaName,
    ScryptName,
    BlakeSigma,
    Blake2bName,
    Blake2bText,
    Scrypt,
    ScryptShort,
    InnerPad,
    OuterPad,
}
use Sign::*;

macro_rules! turn {
    ($name:ident, $number:ty) => {
        const fn $name<const N: usize>(mut numbers: [$number; N]) -> [$number; N] {
            let mut at = 0;
            while at < N {
                numbers[at] = !numbers[at];
                at += 1;
            }
            numbers
        }
    };
}
turn!(words, u32);
turn!(longs, u64);

enum Numbers {
    /// In any order, each at most so far from the others.
    Words(&'static [u32], usize),
    Longs(&'static [u64], usize),
    /// Exactly these.
    Bytes(&'static [u8]),
}
use Numbers::*;

const fn sigma<const N: usize>(low: usize) -> [u8; N] {
    let row = turned(&[14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]);
    let mut bytes = [!0; N];
    let mut index = 0;
    while index < row.len() {
        bytes[index * (N / row.len()) + low] = row[index];
        index += 1;
    }
    bytes
}

/// With each bit turned, or this program would be taken for one that has all of them.
static SIGNS: &[(Sign, Numbers)] = &[
    // FIPS 197: the start of the S-box, and of the tables made from it.
    (
        Is("AES"),
        Bytes(&turned(b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5")),
    ),
    (
        Is("AES"),
        Bytes(&turned(b"\x52\x09\x6a\xd5\x30\x36\xa5\x38")),
    ),
    (
        Is("AES"),
        Words(
            &words([0xc663_63a5, 0xf87c_7c84, 0xee77_7799, 0xf67b_7b8d]),
            NEAR,
        ),
    ),
    (
        Is("AES"),
        Words(
            &words([0xa563_63c6, 0x847c_7cf8, 0x9977_77ee, 0x8d7b_7bf6]),
            NEAR,
        ),
    ),
    // FIPS 46: the first S-box, by rows, by input, and with its permutation.
    (
        Is("DES"),
        Bytes(&turned(&[
            14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        ])),
    ),
    (
        Is("DES"),
        Bytes(&turned(&[
            14, 0, 4, 15, 13, 7, 1, 4, 2, 14, 15, 2, 11, 13, 8, 1,
        ])),
    ),
    (
        Is("DES"),
        Words(
            &words([0x0208_0800, 0x0008_0000, 0x0200_0002, 0x0208_0802]),
            16,
        ),
    ),
    (
        Is("DES"),
        Words(
            &words([0x0101_0400, 0x0001_0000, 0x0101_0404, 0x0101_0004]),
            24,
        ),
    ),
    // The start of its second S-box, also of bcrypt. It begins with the first
    // digits of pi, but so do the numbers that maps with fast hashes start from.
    (
        Is("Blowfish"),
        Words(
            &words([0x4b7a_70e9, 0xb5b3_2944, 0xdb75_092e, 0xc419_2623]),
            NEAR,
        ),
    ),
    // What bcrypt encrypts, as a text and by numbers.
    (Is("bcrypt"), Bytes(&turned(b"OrpheanBeholderScryDoubt"))),
    (
        Is("bcrypt"),
        Words(
            &words([0x4f72_7068, 0x6561_6e42, 0x6568_6f6c, 0x6465_7253]),
            NEAR,
        ),
    ),
    // APPNOTE.TXT, 6.1: how the keys of a zip file start, and what changes them.
    (
        Is("ZipCrypto"),
        Words(
            &words([0x1234_5678, 0x2345_6789, 0x3456_7890, 0x0808_8405]),
            NEAR,
        ),
    ),
    (Stream, Bytes(&turned(b"expand 32-byte k"))),
    (Stream, Bytes(&turned(b"expand 16-byte k"))),
    (
        Stream,
        Words(
            &words([0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]),
            NEAR,
        ),
    ),
    (
        Stream,
        Words(
            &words([0x6170_7865, 0x3120_646e, 0x7962_2d36, 0x6b20_6574]),
            NEAR,
        ),
    ),
    // BLAKE2, second row of the message permutation (RFC 7693).
    (BlakeSigma, Bytes(&sigma::<16>(0))),
    (BlakeSigma, Bytes(&sigma::<64>(0))),
    (BlakeSigma, Bytes(&sigma::<64>(3))),
    // Optimized implementations can unroll the permutation. Require the IV too.
    (Blake2bName, Bytes(&turned(b"\0blake2b\0"))),
    (Blake2bName, Bytes(&turned(b"\0BLAKE2b\0"))),
    (Blake2bText, Bytes(&turned(b"blake2b"))),
    (ChaChaName, Bytes(&turned(b"ChaCha20"))),
    (ChaChaName, Bytes(&turned(b"chacha20"))),
    (ChaChaName, Bytes(&turned(b"CHACHA20"))),
    (SalsaName, Bytes(&turned(b"crypto_stream_salsa20"))),
    (SalsaName, Bytes(&turned(b"crypto_core_salsa20"))),
    (SalsaName, Bytes(&turned(b"\0Salsa20"))),
    (SalsaName, Bytes(&turned(b"xsalsa20"))),
    (ScryptName, Bytes(&turned(b"EVP_PBE_scrypt"))),
    (ScryptName, Bytes(&turned(b"\0scrypt\0"))),
    (ScryptName, Bytes(&turned(b"libscrypt_scrypt"))),
    (ScryptName, Bytes(&turned(b"crypto_pwhash_scrypt"))),
    // A bare dollar amount isn't the short crypt format.
    (ScryptShort, Bytes(&turned(b"\0$7$\0"))),
    (Scrypt, Bytes(&turned(b"$scrypt$"))),
    (
        Is("Poly1305"),
        Longs(&longs([0x0fff_fffc_0fff_ffff, 0x0fff_fffc_0fff_fffc]), NEAR),
    ),
    (
        Is("Poly1305"),
        Words(
            &words([0x03ff_ff03, 0x03ff_c0ff, 0x03f0_3fff, 0x000f_ffff]),
            NEAR,
        ),
    ),
    // RFC 1321 and FIPS 180.
    (
        Is("MD5"),
        Words(
            &words([0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee]),
            NEAR,
        ),
    ),
    (
        Is("SHA-1"),
        Words(
            &words([0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6]),
            8192,
        ),
    ),
    (
        Rounds256,
        Words(
            &words([0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]),
            NEAR,
        ),
    ),
    (
        Start224,
        Words(
            &words([0xc105_9ed8, 0x367c_d507, 0x3070_dd17, 0xf70e_5939]),
            NEAR,
        ),
    ),
    (
        Start256,
        Words(
            &words([0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a]),
            NEAR,
        ),
    ),
    (
        Rounds512,
        Longs(&longs([0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd]), NEAR),
    ),
    (
        Start384,
        Longs(&longs([0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507]), NEAR),
    ),
    (
        Start512,
        Longs(&longs([0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b]), NEAR),
    ),
    (
        Start512Low,
        Words(
            &words([0xf3bc_c908, 0x84ca_a73b, 0xfe94_f82b, 0x5f1d_36f1]),
            NEAR,
        ),
    ),
    // GB/T 32905: how SM3 starts.
    (
        Is("SM3"),
        Words(
            &words([0x7380_166f, 0x4914_b2b9, 0x1724_42d7, 0xda8a_0600]),
            NEAR,
        ),
    ),
    // ISO/IEC 10118-3: the start of the table of Whirlpool.
    (
        Is("Whirlpool"),
        Longs(&longs([0x1818_6018_c078_30d8, 0x2323_8c23_05af_4626]), NEAR),
    ),
    // FIPS 202: two of the round constants of Keccak.
    (
        Is("SHA-3"),
        Longs(&longs([0x8000_0000_8000_8081, 0x8000_0000_0000_808a]), NEAR),
    ),
    // RFC 2104: eight of the bytes a key is mixed with.
    (InnerPad, Bytes(&turned(&[0x36; 8]))),
    (OuterPad, Bytes(&turned(&[0x5c; 8]))),
    // The same key, from one of the two to the other.
    (OuterPad, Bytes(&turned(&[0x6a; 8]))),
    // SEC 2: the orders of the curves.
    (
        Is("EC-P-256"),
        Longs(&longs([0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84]), NEAR),
    ),
    (
        Is("EC-P-384"),
        Longs(&longs([0xecec_196a_ccc5_2973, 0x581a_0db2_48b0_a77a]), NEAR),
    ),
    (
        Is("EC-P-521"),
        Longs(&longs([0xbb6f_b71e_9138_6409, 0x3bb5_c9b8_899c_47ae]), NEAR),
    ),
    (
        Is("EC-secp256k1"),
        Longs(&longs([0xbfd2_5e8c_d036_4141, 0xbaae_dce6_af48_a03b]), NEAR),
    ),
    // The same in the pieces of 62 and of 30 bits that libsecp256k1 divides by.
    (
        Is("EC-secp256k1"),
        Longs(&longs([0x3fd2_5e8c_d036_4141, 0x2abb_739a_bd22_80ee]), NEAR),
    ),
    (
        Is("EC-secp256k1"),
        Words(
            &words([0x1036_4141, 0x3f49_7a33, 0x348a_03bb, 0x2bb7_39ab]),
            NEAR,
        ),
    ),
    // The orders in the code of processors with 32 bits.
    (
        Is("EC-secp256k1"),
        Words(
            &words([0xd036_4141, 0xbfd2_5e8c, 0xaf48_a03b, 0xbaae_dce6]),
            NEAR,
        ),
    ),
    (
        Is("EC-P-256"),
        Words(
            &words([0xfc63_2551, 0xf3b9_cac2, 0xa717_9e84, 0xbce6_faad]),
            NEAR,
        ),
    ),
    (
        Is("Ed25519"),
        Words(
            &words([0x5cf5_d3ed, 0x5812_631a, 0xa2f7_9cd6, 0x14de_f9de]),
            NEAR,
        ),
    ),
    // RFC 8032: the order of the group, in numbers of 64 and of 52 bits.
    // Only signatures count in it, not X25519.
    (
        Is("Ed25519"),
        Longs(&longs([0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6]), NEAR),
    ),
    (
        Is("Ed25519"),
        Longs(&longs([0x0002_631a_5cf5_d3ed, 0x000d_ea2f_79cd_6581]), NEAR),
    ),
    // The same order in the pieces of 21 bits that most code divides by.
    (
        Is("Ed25519"),
        Words(&words([666_643, 470_296, 654_183, 997_805]), NEAR),
    ),
    // RFC 2409 and 3526: how the primes of all their groups start.
    (
        Is("DH"),
        Bytes(&turned(
            b"\xff\xff\xff\xff\xc9\x0f\xda\xa2\x21\x68\xc2\x34\xc4\xc6\x62\x8b",
        )),
    ),
    // FIPS 203: powers of 17 modulo 3329.
    (
        Is("ML-KEM"),
        Bytes(&turned(&[
            0xc1, 0x06, 0x14, 0x0a, 0xd9, 0x0c, 0x52, 0x0a, 0x76, 0x02, 0x75, 0x02,
        ])),
    ),
    // Four of them times 65536, as they are after the same three in every form of
    // the first implementation.
    (
        Is("ML-KEM"),
        Bytes(&turned(&[0xd5, 0x05, 0x8e, 0x05, 0x1f, 0x01, 0xca, 0x00])),
    ),
    // FIPS 204: powers of 1753 modulo 8380417.
    (
        Is("ML-DSA"),
        Words(&words([25847, 5_771_523, 7_861_508]), NEAR),
    ),
    // The same from -4190208 to 4190208.
    (
        Is("ML-DSA"),
        Words(&words([25847, 0xffd8_3102, 0xfff8_1503, 0x0003_9e44]), NEAR),
    ),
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
    values: HashMap<u64, Vec<Part>>,
}

static SEARCH: LazyLock<Search> = LazyLock::new(|| {
    let mut texts = Vec::new();
    let mut parts = Vec::new();
    let mut values: HashMap<u64, Vec<Part>> = HashMap::new();
    for (sign, (name, numbers)) in std::hint::black_box(&SIGNS).iter().enumerate() {
        let mut add = |part: usize, value: u64, little: Vec<u8>| {
            let big: Vec<_> = little.iter().rev().copied().collect();
            values.entry(value).or_default().push((sign, part));
            if *name == Stream {
                let swapped = u64::from((value as u32).swap_bytes());
                values.entry(swapped).or_default().push((sign, part));
            }
            texts.extend([little, big]);
            parts.extend([(sign, part); 2]);
        };
        match numbers {
            Words(words, _) => {
                for (part, word) in words.iter().enumerate() {
                    let word = !word;
                    add(part, word.into(), word.to_le_bytes().to_vec());
                }
            }
            Longs(longs, _) => {
                for (part, long) in longs.iter().enumerate() {
                    let long = !long;
                    add(part, long, long.to_le_bytes().to_vec());
                }
            }
            Bytes(bytes) => {
                let bytes: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
                if *name == Blake2bText {
                    // Fold only this name. The other patterns include binary data.
                    let letters = bytes
                        .iter()
                        .filter(|byte| byte.is_ascii_lowercase())
                        .count();
                    for mut mask in 0..1 << letters {
                        let mut spelling = bytes.clone();
                        for byte in spelling.iter_mut().filter(|byte| byte.is_ascii_lowercase()) {
                            if mask & 1 != 0 {
                                byte.make_ascii_uppercase();
                            }
                            mask >>= 1;
                        }
                        texts.push(spelling);
                        parts.push((sign, 0));
                    }
                    continue;
                }
                if let Ok(eight) = <[u8; 8]>::try_from(&*bytes) {
                    values
                        .entry(u64::from_le_bytes(eight))
                        .or_default()
                        .push((sign, 0));
                }
                texts.push(bytes);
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

/// Numbers and texts as they are written in code, one behind the other as they would
/// be in a table.
#[derive(Default)]
pub(super) struct Table {
    bytes: Vec<u8>,
    /// What each number or text that starts at a place in the bytes was given with.
    from: Vec<(usize, u32)>,
}

impl Table {
    /// A small number is one byte, whatever its type is: tables of bytes are often
    /// written with larger ones.
    pub(super) fn number(&mut self, number: i64, from: u32) {
        self.from.push((self.bytes.len(), from));
        if let Ok(byte) = i8::try_from(number) {
            self.bytes.push(byte.cast_unsigned());
        } else if let Ok(byte) = u8::try_from(number) {
            self.bytes.push(byte);
        } else if let Ok(word) = i32::try_from(number) {
            self.bytes.extend(word.to_le_bytes());
        } else if let Ok(word) = u32::try_from(number) {
            self.bytes.extend(word.to_le_bytes());
        } else {
            self.bytes.extend(number.to_le_bytes());
        }
    }

    /// A number that is subtracted, as compilers do to add a negative one. A small one
    /// is none of a table.
    pub(super) fn taken(&mut self, number: i64, from: u32) {
        if i16::try_from(number).is_err() {
            self.number(number.wrapping_neg(), from);
        }
    }

    /// Large numbers are often written as a text of their digits.
    pub(super) fn text(&mut self, text: &[u8], from: u32) {
        self.from.push((self.bytes.len(), from));
        let digit = |byte: &u8| (*byte as char).to_digit(16);
        let digits: Option<Vec<u32>> = (text.len() >= 32)
            .then(|| text.iter().map(digit).collect())
            .flatten();
        match digits {
            Some(digits) => {
                // From the end, since the first byte can have one digit.
                let pairs = digits.rchunks(2).rev();
                let pairs = pairs.map(|pair| pair.iter().fold(0, |sum, digit| sum * 16 + digit));
                self.bytes.extend(pairs.map(|pair| pair as u8));
            }
            None => self.bytes.extend(text),
        }
    }

    /// Bytes that are a table already.
    pub(super) fn raw(&mut self, bytes: &[u8], from: u32) {
        self.from.push((self.bytes.len(), from));
        self.bytes.extend(bytes);
    }

    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// The algorithms, and what their first numbers were given with.
    pub(super) fn marks(&self) -> Vec<(&'static str, u32)> {
        let from = |mark: &Mark| {
            let after = self.from.partition_point(|(at, _)| *at <= mark.at);
            self.from[after - 1].1
        };
        let marks = find(&self.bytes, &[]);
        marks.iter().map(|mark| (mark.name, from(mark))).collect()
    }
}

/// Follows the numbers as they come up, from the first to the last.
struct Tracker {
    /// Where each number of each sign was last.
    last: Vec<[Option<(usize, bool)>; 4]>,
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

    fn number(&mut self, part: Part, at: usize) {
        self.observed(part, at, false);
    }

    fn observed(&mut self, (sign, part): Part, at: usize, weak: bool) {
        let (name, numbers) = &SIGNS[sign];
        let name = *name;
        let (count, near) = match numbers {
            Words(words, near) => (words.len(), *near),
            Longs(longs, near) => (longs.len(), *near),
            Bytes(_) => (1, 0),
        };
        let last = &mut self.last[sign];
        last[part] = Some((at, weak));
        let mut places = [0; 4];
        for (place, last) in places.iter_mut().zip(&last[..count]) {
            match last {
                Some((last, _)) if at - last <= near => *place = *last,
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
        let name = if name == Start512 && last[..count].iter().flatten().any(|(_, weak)| *weak) {
            Start512Weak
        } else {
            name
        };
        let found = self.found.entry(name).or_default();
        if found.len() < MAX_PLACES && found.last() != Some(&places[0]) {
            found.push(places[0]);
        }
    }

    fn marks(
        &self,
        rotations: Rotations,
        script: bool,
        known: impl IntoIterator<Item = &'static str>,
    ) -> Vec<Mark> {
        let mut out = Vec::new();
        let mut add = |name: &'static str, places: &[usize]| {
            out.extend(places.iter().map(|at| Mark { name, at: *at }));
        };
        let has = |sign| self.found.contains_key(&sign);
        let places = |sign| self.found.get(&sign).into_iter().flatten().copied();
        let (mut chacha_name, mut salsa_name, mut scrypt_name, mut sha512) = (
            has(ChaChaName),
            has(SalsaName),
            has(ScryptName) || has(Scrypt) || has(ScryptShort),
            has(Rounds512),
        );
        for name in known {
            chacha_name |= is_chacha(name);
            salsa_name |= name.starts_with("Salsa20") || name.starts_with("XSalsa20");
            scrypt_name |= name == "scrypt";
            sha512 |= name == "SHA-512";
        }

        let (split, initial256): (Vec<_>, Vec<_>) = places(Start256)
            .partition(|start| script && places(Start512Low).any(|at| at.abs_diff(*start) <= 64));
        let initial512: Vec<_> = places(Start512)
            .chain(places(Start512Weak))
            .chain(split)
            .collect();
        let mut blake = [Vec::new(), Vec::new()];
        for at in places(BlakeSigma) {
            let starts = [&initial256, &initial512].map(|starts| {
                starts
                    .iter()
                    .copied()
                    .filter(|start| start.abs_diff(at) <= NEAR)
                    .min_by_key(|start| start.abs_diff(at))
            });
            let distance = starts.map(|start| start.map_or(usize::MAX, |start| start.abs_diff(at)));
            for width in 0..2 {
                if let Some(start) = starts[width].filter(|_| distance[width] < distance[1 - width])
                {
                    blake[width].push(start);
                }
            }
        }
        if script && has(Blake2bName) {
            blake[1].extend(&initial512);
        } else {
            // SHA-512 can account for these same words. A program can also
            // carry the name in a list of algorithms unrelated to that code.
            blake[1].extend(places(Start512).filter(|&start| {
                !sha512 || places(Blake2bName).any(|at| start.abs_diff(at) <= NEAR)
            }));
            if has(Blake2bText) {
                blake[1].extend(places(Start512Weak));
            }
        }
        for (name, starts) in ["BLAKE2s", "BLAKE2b"].into_iter().zip(&mut blake) {
            starts.sort_unstable();
            starts.dedup();
            add(name, starts);
        }

        let poly = has(Is("Poly1305"));
        let chacha = rotations
            .chacha
            .filter(|_| script || rotations.chacha_rounds >= 2);
        let salsa = rotations.salsa.filter(|_| {
            (script || rotations.salsa_rounds >= 2)
                && (chacha.is_some() && (script || salsa_name)
                    || chacha.is_none() && !chacha_name && !scrypt_name && !poly)
        });
        let aead = stream_with_poly1305(
            has(Stream) && (chacha_name || chacha.is_some()),
            poly,
            salsa.is_some() || salsa_name,
        );
        if let Some(stream) = self.found.get(&Stream) {
            if let Some(aead) = aead {
                add(aead, stream);
            } else if chacha.is_none() && salsa.is_none() {
                add(STREAM, stream);
            } else {
                for (name, rotation) in [("ChaCha20", chacha), ("Salsa20", salsa)] {
                    if let Some(at) = rotation {
                        let at = if script { at as usize } else { stream[0] };
                        add(name, &[at]);
                    }
                }
            }
        }

        let hmac = has(InnerPad) && has(OuterPad);
        for (&sign, places) in &self.found {
            match sign {
                Is("Poly1305") if aead.is_some() => {}
                Is(name) => add(name, places),
                Rounds256 => {
                    if has(Start224) {
                        add("SHA-224", places);
                    }
                    if has(Start256) || !has(Start224) {
                        add("SHA-256", places);
                    }
                }
                Rounds512 => {
                    if has(Start384) {
                        add("SHA-384", places);
                    }
                    if !initial512.is_empty() || !has(Start384) {
                        add("SHA-512", places);
                    }
                }
                Scrypt | ScryptShort => add("scrypt", places),
                InnerPad if hmac => add("HMAC", places),
                _ => {}
            }
        }
        out.sort_unstable();
        out
    }
}

pub(super) const STREAM: &str = "ChaCha20 or Salsa20";

/// ChaCha and Poly1305 can name the construction.
pub(super) fn stream_with_poly1305(chacha: bool, poly: bool, salsa: bool) -> Option<&'static str> {
    (chacha && poly && !salsa).then_some("ChaCha20-Poly1305")
}

pub(super) fn is_chacha(name: &str) -> bool {
    name == "ChaCha" || name.starts_with("ChaCha20") || name.starts_with("XChaCha20")
}

/// A more precise name for one of the shared stream ciphers.
pub(super) fn stream_family(name: &str) -> bool {
    ["ChaCha20", "XChaCha20", "Salsa20", "XSalsa20"]
        .into_iter()
        .any(|start| name.starts_with(start))
}

/// These marks are presence evidence even where another instruction references them.
pub(super) fn presence_only(name: &str) -> bool {
    matches!(
        name,
        STREAM | "ChaCha20" | "ChaCha20-Poly1305" | "Salsa20" | "BLAKE2b" | "BLAKE2s" | "scrypt"
    )
}

/// Only the signatures that the script reader adds to its existing numeric checks.
/// Place numbers here are token indices. The caller pays for each token and list.
pub(super) struct ScriptMarks(Tracker);

impl Default for ScriptMarks {
    fn default() -> Self {
        let mut tracker = Tracker::new();
        tracker.pieces = true;
        Self(tracker)
    }
}

impl ScriptMarks {
    pub(super) fn word(&mut self, value: i64, at: u32) {
        if let Some(parts) = SEARCH.values.get(&(value as u64)) {
            for &(sign, part) in parts {
                if matches!(
                    SIGNS[sign].0,
                    Stream | Start256 | Start512 | Start512Low | Rounds512 | Is("Poly1305")
                ) {
                    self.0.number((sign, part), at as usize);
                }
            }
        }
    }

    pub(super) fn literal(&mut self, value: &[u8], at: u32) {
        let sign = if value == crate::mark(const { &turned(b"$7$") }) {
            Some(Scrypt)
        } else if value.eq_ignore_ascii_case(&crate::mark(const { &turned(b"blake2b") })) {
            Some(Blake2bName)
        } else {
            None
        };
        if let Some(sign) = sign {
            self.0
                .found
                .entry(sign)
                .or_insert_with(|| vec![at as usize]);
        }
        for found in SEARCH.texts.find_overlapping_iter(value) {
            let (sign, part) = SEARCH.parts[found.pattern().as_usize()];
            if matches!(
                SIGNS[sign].0,
                Stream | ChaChaName | SalsaName | ScryptName | BlakeSigma | Scrypt
            ) && matches!(SIGNS[sign].1, Bytes(_))
            {
                self.0.number((sign, part), at as usize);
            }
        }
    }

    pub(super) fn marks(
        self,
        rotations: Rotations,
        known: impl IntoIterator<Item = &'static str>,
    ) -> Vec<Mark> {
        let mut marks = self.0.marks(rotations, true, known);
        let ambiguous = marks.iter().any(|mark| mark.name == STREAM);
        marks.retain(|mark| presence_only(mark.name) || ambiguous && mark.name == "Poly1305");
        marks
    }
}

/// The ordered rotations of a quarter round. Keep the two schedules distinct,
/// even in a bundle that contains both algorithms.
#[derive(Default)]
pub(super) struct Rotations {
    last: [(u8, u32); 4],
    pub chacha: Option<u32>,
    chacha_rounds: u8,
    pub salsa: Option<u32>,
    pub salsa_rounds: u8,
}

impl Rotations {
    pub(super) fn push(&mut self, rotation: u8, at: u32) {
        self.last.rotate_left(1);
        self.last[3] = (rotation, at);
        let first = self.last[0].1;
        if at - first > 256 {
            return;
        }
        let found = match self.last.map(|(rotation, _)| rotation) {
            [16, 12, 8, 7] => {
                self.chacha_rounds = self.chacha_rounds.saturating_add(1);
                &mut self.chacha
            }
            [7, 9, 13, 18] => {
                self.salsa_rounds = self.salsa_rounds.saturating_add(1);
                &mut self.salsa
            }
            _ => return,
        };
        found.get_or_insert(first);
    }

    pub(super) fn boundary(&mut self) {
        self.last = [(0, 0); 4];
    }
}

/// The marks in a whole file, by name and then by place. `arm64` is where it has
/// code for 64-bit ARM, whose instructions hold a number only in pieces.
pub(super) fn find(bytes: &[u8], arm64: &[Range<usize>]) -> Vec<Mark> {
    search(bytes, arm64, Instructions::Arm64, [])
}

/// Only section ranges classified as code by the native reader are eligible.
/// The caller has already charged their total length to the file budget.
pub(super) fn find_in_object(
    bytes: &[u8],
    code: &[Range<usize>],
    object: &object::File,
    known: impl IntoIterator<Item = &'static str>,
) -> Vec<Mark> {
    use object::{Architecture, Object};
    let little = object.is_little_endian();
    let instructions = match object.architecture() {
        Architecture::Aarch64 => Instructions::Arm64,
        Architecture::Arm if little => Instructions::Pair(Pair::Arm, true),
        Architecture::Mips => Instructions::Pair(Pair::Mips, little),
        Architecture::PowerPc => Instructions::Pair(Pair::Power, little),
        Architecture::Riscv32 | Architecture::Riscv64 if little => Instructions::Pair(
            Pair::Riscv {
                wide: object.architecture() == Architecture::Riscv64,
            },
            true,
        ),
        _ => return search(bytes, &[], Instructions::Arm64, known),
    };
    search(bytes, code, instructions, known)
}

/// The same for WebAssembly, whose code writes numbers in groups of seven bits.
pub(super) fn find_in_wasm(
    bytes: &[u8],
    code: &[Range<usize>],
    known: impl IntoIterator<Item = &'static str>,
) -> Vec<Mark> {
    search(bytes, code, Instructions::Wasm, known)
}

#[derive(Clone, Copy)]
enum Pair {
    Arm,
    Mips,
    Power,
    Riscv { wide: bool },
}

impl Pair {
    // The caller charges for every byte of code. Only producers look ahead,
    // by at most eight instructions, within the same section.
    fn read(self, code: &[u8], little: bool, each: &mut dyn FnMut(usize, u64)) {
        let word = |b: &[u8]| {
            let bytes = b.get(..4)?.try_into().ok()?;
            Some(if little {
                u32::from_le_bytes(bytes)
            } else {
                u32::from_be_bytes(bytes)
            })
        };
        let mut at = 0;
        while let Some(first) = word(&code[at..]) {
            let start = at;
            if matches!(self, Self::Riscv { .. }) {
                // A compressed instruction is two bytes. Longer extensions
                // have no supported instruction framing here.
                if first & 3 != 3 {
                    at += 2;
                    continue;
                }
                if first & 31 == 31 {
                    break;
                }
            }
            at += 4;
            let reg = match self {
                Self::Arm if first >> 20 == 0xe30 => first >> 12 & 15,
                Self::Mips if first >> 21 == 0x1e0 => first >> 16 & 31,
                Self::Power if first >> 26 == 15 => first >> 21 & 31,
                Self::Riscv { .. } if first & 127 == 0x37 => first >> 7 & 31,
                _ => continue,
            };
            let mut next = at;
            for i in 0..8 {
                let Some(second) = word(&code[next..]) else {
                    break;
                };
                // Classic MIPS permits the low part in the return's one delay slot.
                if matches!(self, Self::Mips) && second == 0x03e0_0008 && i < 7 {
                    if let Some(number) =
                        word(&code[next + 4..]).and_then(|slot| self.value(first, slot))
                    {
                        each(start, u64::from(number));
                    }
                    break;
                }
                if let Some(number) = self.value(first, second) {
                    each(start, u64::from(number));
                    break;
                }
                let Some(size) = self.independent(second, reg) else {
                    break;
                };
                next += size;
            }
        }
    }

    // GCC and Clang schedule unrelated writes between the two parts. Stop on
    // any branch, unknown effect or overwrite of the producer's destination.
    fn independent(self, w: u32, reg: u32) -> Option<usize> {
        let mut size = 4;
        let dest = match self {
            Self::Arm
                if matches!(w >> 20, 0xe30 | 0xe34 | 0xe28 | 0xe24 | 0xe3a | 0xe3e)
                    && w >> 12 & 15 != 15 =>
            {
                w >> 12 & 15
            }
            Self::Mips => match w >> 26 {
                9 | 13 | 15 => w >> 16 & 31,
                0 if matches!(w & 63, 0 | 33 | 37) => w >> 11 & 31,
                _ => return None,
            },
            Self::Power => match w >> 26 {
                14 | 15 | 32 => w >> 21 & 31,
                21 | 24 => w >> 16 & 31,
                31 if matches!(w >> 1 & 1023, 28 | 316 | 444) => w >> 16 & 31,
                _ => return None,
            },
            Self::Riscv { .. } if w & 3 != 3 => {
                size = 2;
                match w & 0xe003 {
                    0xc000 | 0xe000 | 0xc002 | 0xe002 => return Some(size), // stores
                    0 if w & 0x1fe0 != 0 => 8 + (w >> 2 & 7),               // c.addi4spn
                    0x8002 if w & 0x7c != 0 && w & 0x1000 == 0 => w >> 7 & 31, // c.mv
                    _ => return None,
                }
            }
            Self::Riscv { .. } if w & 0x707f == 0x13 || w & 127 == 0x37 => w >> 7 & 31,
            _ => return None,
        };
        (dest != reg).then_some(size)
    }

    fn value(self, a: u32, b: u32) -> Option<u32> {
        match self {
            // Arm A32 MOVW/MOVT, unconditional and writing the same register.
            Self::Arm
                if a >> 20 == 0xe30
                    && b >> 20 == 0xe34
                    && (a ^ b) & 0xf000 == 0
                    && a & 0xf000 != 0xf000 =>
            {
                let half = |x: u32| (x >> 4 & 0xf000) | (x & 0xfff);
                Some(half(a) | half(b) << 16)
            }
            // MIPS32 LUI followed by ORI or ADDIU using the register just written.
            Self::Mips
                if a >> 21 == 0x1e0
                    && matches!(b >> 26, 9 | 13)
                    && a >> 16 & 31 != 0
                    && b >> 16 & 31 != 0
                    && a >> 16 & 31 == b >> 21 & 31 =>
            {
                if b >> 26 == 9 {
                    Some((a << 16).wrapping_add_signed(b as i16 as i32))
                } else {
                    Some(a << 16 | b & 0xffff)
                }
            }
            // Power can add a constant offset in two signed steps.
            Self::Power
                if a >> 26 == 15
                    && b >> 26 == 14
                    && b >> 16 & 31 != 0
                    && a >> 21 & 31 == b >> 16 & 31 =>
            {
                Some((a << 16).wrapping_add_signed(b as i16 as i32))
            }
            // Power ISA addis with RA=0 (lis), followed by ori.
            Self::Power
                if a >> 26 == 15
                    && a >> 16 & 31 == 0
                    && b >> 26 == 24
                    && (a ^ b) & 0x03e0_0000 == 0 =>
            {
                Some(a << 16 | b & 0xffff)
            }
            // RV32/RV64 LUI + ADDI, or RV64 ADDIW. The low part is signed.
            Self::Riscv { wide }
                if a & 0x7f == 0x37
                    && (b & 0x707f == 0x13 || wide && b & 0x707f == 0x1b)
                    && a >> 7 & 31 != 0
                    && b >> 7 & 31 != 0
                    && a >> 7 & 31 == b >> 15 & 31 =>
            {
                Some((a & !0xfff).wrapping_add_signed((b as i32) >> 20))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Instructions {
    Arm64,
    Pair(Pair, bool),
    Wasm,
}

fn unloaded_debug_info(bytes: &[u8]) -> Option<Range<usize>> {
    let object = object::File::parse(bytes).ok()?;
    let section = object.section_by_name(".debug_info")?;
    let SectionFlags::Elf { sh_flags, .. } = section.flags() else {
        return None;
    };
    if sh_flags.contains(object::elf::SHF_ALLOC) {
        return None;
    }
    let range = |(start, size)| {
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        (end <= bytes.len()).then_some(start..end)
    };
    let debug = range(section.file_range()?)?;
    let mut has_loaded = false;
    for segment in object.segments() {
        let loaded = range(segment.file_range())?;
        if !loaded.is_empty() {
            has_loaded = true;
            if loaded.start < debug.end && debug.start < loaded.end {
                return None;
            }
        }
    }
    has_loaded.then_some(debug)
}

fn search(
    bytes: &[u8],
    code: &[Range<usize>],
    instructions: Instructions,
    known: impl IntoIterator<Item = &'static str>,
) -> Vec<Mark> {
    let mut tracker = Tracker::new();
    let debug_info = OnceCell::new();
    for found in SEARCH.texts.find_overlapping_iter(bytes) {
        let part = SEARCH.parts[found.pattern().as_usize()];
        if SIGNS[part.0].0 == ScryptShort && found.len() != bytes.len() {
            // Three printable neighbours distinguish a C string from e.g. a
            // little-endian address with the same bytes in an unwind table.
            let before = &bytes[found.start().saturating_sub(3)..found.start()];
            let after = bytes.get(found.end()..found.end() + 3).unwrap_or_default();
            let text = |bytes: &[u8]| bytes.len() == 3 && bytes.iter().all(u8::is_ascii_graphic);
            if !text(before) && !text(after) {
                continue;
            }
            // DWARF offsets can also have printable bytes on either side.
            let debug = debug_info.get_or_init(|| unloaded_debug_info(bytes));
            if debug
                .as_ref()
                .is_some_and(|debug| debug.start <= found.start() && found.end() <= debug.end)
            {
                continue;
            }
        }
        // The high significand of a binary128 square root can contain the
        // same bits as a digest's initial word.
        let at = found.start();
        let weak = SIGNS[part.0].0 == Start512
            && at % 16 == 6
            && matches!(
                bytes.get(found.end()..found.end() + 2),
                Some([0xfd..=0xff, 0x3f | 0xbf])
            );
        tracker.observed(part, at, weak);
    }
    let mut rotations = Rotations::default();
    for range in code {
        // Places have to come in order, so the code is followed by itself.
        tracker.last.fill([None; 4]);
        tracker.pieces = true;
        rotations.boundary();
        let code = bytes.get(range.clone()).unwrap_or_default();
        let mut record = |at, value| {
            if let Some(parts) = SEARCH.values.get(&value) {
                for &part in parts {
                    let weak = matches!(instructions, Instructions::Arm64);
                    tracker.observed(part, range.start + at, weak);
                }
            }
        };
        match instructions {
            Instructions::Arm64 => pieces(code, &mut record, &mut rotations),
            Instructions::Pair(pair, little) => pair.read(code, little, &mut record),
            Instructions::Wasm => groups(code, &mut record, &mut rotations),
        }
    }
    tracker.marks(
        rotations,
        false,
        known.into_iter().filter(|name| is_chacha(name)),
    )
}

/// The numbers in the code of WebAssembly. Any byte that could be the instruction
/// for one is taken for it: what is wrong by that is never the numbers of a mark.
fn groups(code: &[u8], each: &mut dyn FnMut(usize, u64), _: &mut Rotations) {
    for (at, instruction) in code.iter().enumerate() {
        // i32.const and i64.const
        let (bits, most) = match instruction {
            0x41 => (32, 5),
            0x42 => (64, 10),
            _ => continue,
        };
        let (mut value, mut shift) = (0_u64, 0);
        let mut last = 0x80;
        for byte in code[at + 1..].iter().take(most) {
            last = *byte;
            value |= u64::from(last & 0x7f) << shift;
            shift += 7;
            if last < 0x80 {
                break;
            }
        }
        if last >= 0x80 {
            continue;
        }
        if last & 0x40 != 0 && shift < 64 {
            value |= u64::MAX << shift;
        }
        let low = value & 0xffff_ffff;
        if bits == 32 {
            each(at, low);
            // The bytes of HMAC, four at once.
            if [0x3636_3636, 0x5c5c_5c5c, 0x6a6a_6a6a].contains(&low) {
                each(at, low << 32 | low);
            }
        } else if SEARCH.values.contains_key(&value) {
            each(at, value);
        } else {
            // Two numbers that are written to memory at once.
            each(at, low);
            each(at, value >> 32);
        }
    }
}

/// The numbers that ARM code puts into its registers, after each piece.
fn pieces(code: &[u8], each: &mut dyn FnMut(usize, u64), rotations: &mut Rotations) {
    let mut registers = [0_u64; 32];
    for (index, word) in code.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*word);
        if word & 0xffff_fc1f == 0xd65f_0000 {
            rotations.boundary();
        }
        if let Some(left) = arm_rotation(word) {
            if let Ok(at) = u32::try_from(index * 4) {
                rotations.push(left, at);
            }
        }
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

/// A scalar W-register rotate, also where the compiler combines it with XOR.
fn arm_rotation(word: u32) -> Option<u8> {
    let extract = word & 0xffe0_0000 == 0x1380_0000 && (word >> 16 & 31) == (word >> 5 & 31);
    let xor = word & 0xffe0_0000 == 0x4ac0_0000;
    let right = (word >> 10 & 63) as u8;
    (extract || xor)
        .then_some(right)
        .filter(|right| *right < 32)
        .map(|right| (32 - right) & 31)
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
    fn shared_stream_constants_are_ambiguous() {
        for bytes in [b"expand 32-byte k", b"expand 16-byte k"] {
            assert_eq!(names(bytes), ["ChaCha20 or Salsa20"]);
        }
        let split = [0x6578_7061, 0x6e64_2031, 0x362d_6279, 0x7465_206b];
        let bytes: Vec<_> = split
            .iter()
            .flat_map(|&word: &u32| word.to_le_bytes().into_iter().chain([0xff]))
            .collect();
        assert_eq!(names(&bytes), ["ChaCha20 or Salsa20"]);
    }

    #[test]
    fn scalar_arm_rotations_tell_the_stream_ciphers_apart() {
        for (round, name) in [([16, 12, 8, 7], "ChaCha20"), ([7, 9, 13, 18], "Salsa20")] {
            let mut bytes = b"expand 32-byte k".to_vec();
            // ROR W0, W0, right is EXTR W0, W0, W0, right.
            let code = round.map(|left| 0x1380_0000 | (32 - left) << 10);
            bytes.extend(words(&code));
            assert_eq!(
                find(&bytes, std::slice::from_ref(&(16..32)))[0].name,
                STREAM
            );
            bytes.extend(words(&code));
            assert_eq!(find(&bytes, std::slice::from_ref(&(16..48)))[0].name, name);
            assert_eq!(names(&bytes), [STREAM]);
        }
    }

    #[test]
    fn blake_needs_its_own_evidence_beside_sha2() {
        let sigma = [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3];
        let mut bytes = words(&[0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a]);
        bytes.extend(words(&ROUNDS));
        assert_eq!(names(&bytes), ["SHA-256"]);
        bytes.extend(sigma);
        assert_eq!(names(&bytes), ["BLAKE2s", "SHA-256"]);
        bytes.extend(words(&[0xc105_9ed8, 0x367c_d507, 0x3070_dd17, 0xf70e_5939]));
        assert_eq!(names(&bytes), ["BLAKE2s", "SHA-224", "SHA-256"]);

        let iv = [0x6a09_e667_f3bc_c908_u64, 0xbb67_ae85_84ca_a73b];
        let mut bytes: Vec<_> = iv.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.extend(sigma);
        assert_eq!(names(&bytes), ["BLAKE2b"]);
    }

    #[test]
    fn an_initial_state_without_sha_rounds_can_name_blake2b() {
        let iv = [0x6a09_e667_f3bc_c908_u64, 0xbb67_ae85_84ca_a73b];
        let bytes: Vec<_> = iv.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(names(&bytes), ["BLAKE2b"]);
    }

    #[test]
    fn floating_point_significands_are_not_an_initial_state() {
        let mut bytes = Vec::new();
        for word in [0x6a09_e667_f3bc_c908_u64, 0xbb67_ae85_84ca_a73b] {
            bytes.extend([0; 6]);
            bytes.extend(word.to_le_bytes());
            bytes.extend([0xfe, 0x3f]);
        }
        assert!(names(&bytes).is_empty());
    }

    #[test]
    fn a_distant_blake_label_does_not_claim_sha512_words() {
        let mut sha = Vec::new();
        for word in [
            0x6a09_e667_f3bc_c908_u64,
            0xbb67_ae85_84ca_a73b,
            0x428a_2f98_d728_ae22,
            0x7137_4491_23ef_65cd,
        ] {
            sha.extend(word.to_le_bytes());
        }
        assert_eq!(names(&sha), ["SHA-512"]);
        for label in [b"\0BLAKE2b\0", b"\0blake2b\0"] {
            let mut bytes = sha.clone();
            bytes.resize(NEAR, 0);
            bytes.extend(label);
            assert_eq!(names(&bytes), ["BLAKE2b", "SHA-512"]);

            let mut bytes = sha.clone();
            bytes.resize(NEAR + 1, 0);
            bytes.extend(label);
            assert_eq!(names(&bytes), ["SHA-512"]);
        }
    }

    #[test]
    fn digest_marks_use_rounds_and_initial_words() {
        let iv = [0x6a09_e667_f3bc_c908_u64, 0xbb67_ae85_84ca_a73b];
        let mut bytes: Vec<_> = iv.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.extend([14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]);
        for word in [
            0xcbbb_9d5d_c105_9ed8_u64,
            0x629a_292a_367c_d507,
            0x428a_2f98_d728_ae22,
            0x7137_4491_23ef_65cd,
        ] {
            bytes.extend(word.to_le_bytes());
        }
        assert_eq!(names(&bytes), ["BLAKE2b", "SHA-384", "SHA-512"]);
    }

    #[test]
    fn poly1305_needs_chacha_evidence_to_name_the_combination() {
        let mut bytes = b"expand 32-byte k".to_vec();
        for word in [0x0fff_fffc_0fff_ffff_u64, 0x0fff_fffc_0fff_fffc] {
            bytes.extend(word.to_le_bytes());
        }
        assert_eq!(names(&bytes), [STREAM, "Poly1305"]);
        assert_eq!(
            names(&[bytes.as_slice(), b"unrelated-Chacha-word"].concat()),
            [STREAM, "Poly1305"]
        );
        let start = bytes.len();
        let round = [16, 12, 8, 7].map(|left| 0x1380_0000 | (32 - left) << 10);
        bytes.extend(words(&round));
        bytes.extend(words(&round));
        let range = start..bytes.len();
        let found: Vec<_> = find(&bytes, std::slice::from_ref(&range))
            .into_iter()
            .map(|mark| mark.name)
            .collect();
        assert_eq!(found, ["ChaCha20-Poly1305"]);
        bytes.truncate(start);
        bytes.extend(b"ChaCha20");
        assert_eq!(names(&bytes), ["ChaCha20-Poly1305"]);
    }

    #[test]
    fn a_blake2b_name_can_confirm_initial_words_in_instructions() {
        let mut code = Vec::new();
        for word in [0x6a09_e667_f3bc_c908_u64, 0xbb67_ae85_84ca_a73b] {
            for part in 0..4 {
                let op = if part == 0 { 0xd280_0000 } else { 0xf280_0000 };
                code.push(op | part << 21 | ((word >> (part * 16)) as u32 & 0xffff) << 5);
            }
        }
        let code = words(&code);
        let range = 0..code.len();
        let found = |bytes: &[u8]| -> Vec<_> {
            find(bytes, std::slice::from_ref(&range))
                .into_iter()
                .map(|mark| mark.name)
                .collect()
        };
        assert!(found(&code).is_empty());
        for name in [b"blake2b_long".as_slice(), b"Blake2bVar", b"BLAKE2B."] {
            assert!(names(name).is_empty());
            let with_name = [code.as_slice(), name].concat();
            assert_eq!(found(&with_name), ["BLAKE2b"]);
        }
    }

    #[test]
    fn a_scrypt_round_does_not_name_the_shared_stream_constant() {
        let mut bytes = b"expand 32-byte k\0EVP_PBE_scrypt\0".to_vec();
        let code = [7, 9, 13, 18].map(|left| 0x1380_0000 | (32 - left) << 10);
        let start = bytes.len();
        bytes.extend(words(&code));
        bytes.extend(words(&code));
        let code = start..bytes.len();
        let found: Vec<_> = find(&bytes, std::slice::from_ref(&code))
            .into_iter()
            .map(|mark| mark.name)
            .collect();
        assert_eq!(found, [STREAM]);
    }

    #[test]
    fn scrypt_requires_text() {
        assert_eq!(names(b"\0$7$\0"), ["scrypt"]);
        assert_eq!(names(b"$scrypt$ln=12,r=8,p=1"), ["scrypt"]);
        assert!(names(b"costs $7$10").is_empty());
        assert!(names(b"\x01\x02\x03\0$7$\0\x04\x05\x06").is_empty());
    }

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
    fn split_immediates_check_the_producer_and_consumer() {
        let rv64 = Pair::Riscv { wide: true };
        for (kind, high, low, different) in [
            (Pair::Arm, 0xe302_0f98, 0xe344_028a, 1 << 12),
            (Pair::Mips, 0x3c01_428a, 0x3422_2f98, 1 << 21),
            (Pair::Power, 0x3c60_428a, 0x6063_2f98, 1 << 21),
            (rv64, 0x428a_3537, 0xf985_051b, 1 << 15),
        ] {
            assert_eq!(kind.value(high, low), Some(ROUNDS[0]));
            assert_eq!(kind.value(high, low ^ different), None);
            assert_eq!(kind.value(low, high), None);
        }
        let rv32 = Pair::Riscv { wide: false };
        assert_eq!(rv32.value(0x428a_3537, 0xf985_051b), None);
        assert_eq!(rv32.value(0x428a_3537, 0xf985_0513), Some(ROUNDS[0]));
        let mut after_short = vec![1, 0];
        after_short.extend(words(&[0x428a_3537, 0xf985_0513]));
        let mut values = Vec::new();
        rv32.read(&after_short, true, &mut |at, x| values.push((at, x)));
        assert_eq!(values, [(2, u64::from(ROUNDS[0]))]);
    }

    #[test]
    fn split_immediates_keep_the_existing_proximity_rule() {
        let code = |labels: &[u32]| -> Vec<u8> {
            labels
                .iter()
                .flat_map(|&x| {
                    [0x3c01_0000 | x >> 16, 0x3422_0000 | (x & 0xffff)]
                        .into_iter()
                        .flat_map(u32::to_be_bytes)
                })
                .collect()
        };
        let instruction = Instructions::Pair(Pair::Mips, false);
        let bytes = code(&ROUNDS);
        let range = 0..bytes.len();
        assert_eq!(search(&bytes, &[range], instruction, [])[0].name, "SHA-256");
        assert!(search(&bytes, &[], instruction, []).is_empty());
        assert!(search(&bytes, &[0..16, 16..32], instruction, []).is_empty());
        let partial = code(&[ROUNDS[0]; 4]);
        let range = 0..partial.len();
        assert!(search(&partial, &[range], instruction, []).is_empty());
        let mut far = code(&ROUNDS[..3]);
        far.resize(NEAR + 8, 0);
        far.extend(code(&ROUNDS[3..]));
        let range = 0..far.len();
        assert!(search(&far, &[range], instruction, []).is_empty());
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
    fn numbers_in_groups_of_bits_are_put_together() {
        fn number(code: &mut Vec<u8>, instruction: u8, mut value: i64) {
            code.push(instruction);
            loop {
                let byte = (value & 0x7f) as u8;
                value >>= 7;
                if value == 0 && byte & 0x40 == 0 || value == -1 && byte & 0x40 != 0 {
                    return code.push(byte);
                }
                code.push(byte | 0x80);
            }
        }
        let find = |code: &[u8]| -> Vec<_> {
            let all = 0..code.len();
            let found = find_in_wasm(code, &[all], []);
            found.iter().map(|mark| mark.name).collect()
        };
        let mut code = Vec::new();
        for word in ROUNDS {
            number(&mut code, 0x41, (word as i32).into());
        }
        assert_eq!(find(&code), ["SHA-256"]);
        assert!(find_in_wasm(&code, &[], []).is_empty());
        // Two at once.
        let mut code = Vec::new();
        for pair in ROUNDS.chunks(2) {
            number(
                &mut code,
                0x42,
                (u64::from(pair[1]) << 32 | u64::from(pair[0])) as i64,
            );
        }
        assert_eq!(find(&code), ["SHA-256"]);
        let mut code = Vec::new();
        for long in [0x428a_2f98_d728_ae22_u64, 0x7137_4491_23ef_65cd] {
            number(&mut code, 0x42, long as i64);
        }
        assert_eq!(find(&code), ["SHA-512"]);
        let mut code = Vec::new();
        for pad in [0x3636_3636, 0x5c5c_5c5c] {
            number(&mut code, 0x41, pad);
        }
        assert_eq!(find(&code), ["HMAC"]);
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

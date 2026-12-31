//! Public encryption declarations. Costs are data, never loop bounds.
//! No encrypted payload, verifier, salt or key is used to identify a choice.
use super::{
    algorithms,
    settings::xml::{Event, Xml},
    Cryptography, Evidence, File, Occurrence, WorkValue, SPENT,
};
const UNKNOWN: &str =
    "has encryption metadata that is unsupported, incomplete or over the size limit";

struct Inventory<'a> {
    into: &'a mut Cryptography,
    path: &'a str,
}

impl Inventory<'_> {
    fn choice(
        &mut self,
        field: &str,
        name: &str,
        bits: Option<&'static str>,
        work: &[(&'static str, u64)],
    ) {
        let Some(algorithm) = algorithms::named(name) else {
            return;
        };
        let place = Occurrence {
            evidence: Evidence::Config,
            location: self.path.to_owned(),
            line: None,
            symbol: field.to_owned(),
            caller: None,
            source: None,
        };
        let costs = work
            .iter()
            .map(|&(k, v)| (k, WorkValue::Number(v)))
            .collect();
        self.into
            .found_with_work(algorithm.with(bits), None, place, costs);
        self.into.read += 1;
    }

    fn hash(&mut self, field: &str, name: &str, rounds: Option<u64>) -> Option<()> {
        let name = match name {
            "sha1" | "SHA1" => "SHA-1",
            "sha256" | "SHA256" => "SHA-256",
            "sha384" | "SHA384" => "SHA-384",
            "sha512" | "SHA512" => "SHA-512",
            _ => return None,
        };
        self.choice(
            field,
            name,
            None,
            rounds.map(|n| ("iterations", n)).as_slice(),
        );
        Some(())
    }

    fn aes(&mut self, field: &str, name: &str, size: u64) -> Option<()> {
        let bits = match size {
            128 => "128",
            192 => "192",
            256 => "256",
            _ => return None,
        };
        self.choice(field, name, Some(bits), &[]);
        Some(())
    }

    fn volume(&mut self, field: &str, mode: &str, bytes: u64) -> Option<()> {
        let (name, mult) = match mode {
            // XTS uses two AES keys of the same size.
            "xts-plain64" | "xts-plain" => ("AES-XTS", 4),
            "cbc-plain" | "cbc-plain64" | "cbc-essiv:sha256" => ("AES-CBC", 8),
            _ => return None,
        };
        self.aes(field, name, bytes.checked_mul(mult)?)
    }

    // LUKS1 phdr and the primary LUKS2 JSON metadata area.
    fn luks(&mut self, b: &[u8]) -> Option<()> {
        if b.get(6..8)? == [0, 1] {
            let text = |at: usize| {
                std::str::from_utf8(b.get(at..at + 32)?.split(|&c| c == 0).next()?).ok()
            };
            let bytes = u32::from_be_bytes(b.get(108..112)?.try_into().ok()?);
            if text(8) == Some("aes") {
                self.volume("LUKS1 cipher", text(40)?, bytes.into())?;
            }
            self.hash("LUKS1 hashSpec", text(72)?, None)?;
            for (i, slot) in b.get(208..592)?.as_chunks::<48>().0.iter().enumerate() {
                if slot[..4] == 0xac71f3u32.to_be_bytes() {
                    let n = u32::from_be_bytes(slot[4..8].try_into().ok()?);
                    self.choice(
                        &format!("LUKS1 key slot {i}"),
                        "PBKDF2",
                        None,
                        &[("iterations", n.into())],
                    );
                }
            }
            return Some(());
        }
        if b.get(6..8)? != [0, 2] || !b.len().is_power_of_two() || b.len() < 16384 {
            return None;
        }
        let json = b.get(4096..)?.split(|&c| c == 0).next()?;
        // Bound JSON object allocation independently of requested KDF costs.
        if json.len() > 65536 {
            return None;
        }
        let crate::rules::Unique(root) = serde_json::from_slice(json).ok()?;
        for i in 0..32 {
            let index = i.to_string();
            let Some(slot) = root["keyslots"].get(&index) else {
                continue;
            };
            if slot["type"] != "luks2" {
                continue;
            }
            let field = format!("LUKS2 key slot {i}");
            let k = &slot["kdf"];
            match k["type"].as_str()? {
                "pbkdf2" => {
                    self.choice(
                        &field,
                        "PBKDF2",
                        None,
                        &[("iterations", k["iterations"].as_u64()?)],
                    );
                    self.hash(&field, k["hash"].as_str()?, None)?;
                }
                typ @ ("argon2" | "argon2i" | "argon2id") => {
                    self.choice(
                        &field,
                        if typ == "argon2id" {
                            "Argon2id"
                        } else {
                            "Argon2"
                        },
                        None,
                        &[
                            ("passes", k["time"].as_u64()?),
                            ("memory-kib", k["memory"].as_u64()?),
                            ("lanes", k["cpus"].as_u64()?),
                        ],
                    );
                }
                _ => continue,
            }
        }
        for i in 0..32 {
            let Some(digest) = root["digests"].get(i.to_string()) else {
                continue;
            };
            let mut sizes = digest["keyslots"]
                .as_array()?
                .iter()
                .map(|id| root["keyslots"][id.as_str()?]["key_size"].as_u64());
            let Some(Some(size)) = sizes.next() else {
                continue;
            };
            if sizes.any(|s| s != Some(size)) {
                continue;
            }
            for id in digest["segments"].as_array()?.iter().take(32) {
                let segment = &root["segments"][id.as_str()?];
                if segment["type"] == "crypt" {
                    self.volume(
                        "LUKS2 segment",
                        segment["encryption"].as_str()?.strip_prefix("aes-")?,
                        size,
                    )?;
                }
            }
        }
        Some(())
    }

    // APPNOTE 4.3.12 and WinZip AES extra field 0x9901 (AE-1 and AE-2).
    fn zip(&mut self, b: &[u8]) -> Option<()> {
        if !b.starts_with(b"PK\x01\x02") || le16(b, 8)? & 0x41 != 1 {
            return None;
        }
        if le16(b, 10)? != 99 {
            self.choice("ZIP traditional encryption", "ZipCrypto", None, &[]);
            return Some(());
        }
        let mut fields = b.get(46 + usize::from(le16(b, 28)?)..)?;
        while !fields.is_empty() {
            let id = le16(fields, 0)?;
            let size = 4 + usize::from(le16(fields, 2)?);
            let data = take(&mut fields, size)?;
            if id == 0x9901
                && data.len() == 11
                && matches!(le16(data, 4)?, 1 | 2)
                && data[6..8] == *b"AE"
            {
                let bits = match data[8] {
                    1 => 128,
                    2 => 192,
                    3 => 256,
                    _ => return None,
                };
                self.aes("WinZip AES", "AES-CTR", bits)?;
                self.choice("WinZip AES", "PBKDF2", None, &[("iterations", 1000)]);
                self.choice("WinZip AES", "HMAC-SHA-1", None, &[]);
                return Some(());
            }
        }
        None
    }
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (piece, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(piece)
}
fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le64(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

pub(super) fn header(into: &mut Cryptography, path: &str, format: &str, b: &[u8]) {
    let mut inventory = Inventory { into, path };
    let parsed = match format {
        "LUKS" => inventory.luks(b),
        "ZIP" => inventory.zip(b),
        "7z" => {
            inventory.aes("7z AES", "AES-CBC", 256);
            // 7zAES NumCyclesPower = 63 denotes direct key material.
            if let Some(power) = b.first().map(|n| n & 63).filter(|&n| n != 63) {
                inventory.hash("7z AES", "SHA256", Some(1u64 << power));
            }
            b.first().map(|_| ())
        }
        _ => None,
    };
    if parsed.is_none() {
        inventory.into.missed(path, UNKNOWN)
    }
}

// KDBX outer header, and the typed variant dictionary in KDBX 4.
impl Inventory<'_> {
    fn keepass(&mut self, b: &[u8]) -> Option<()> {
        let major = le16(b, 10)?;
        if !matches!(major, 3 | 4) {
            return None;
        }
        let mut rest = b.get(12..)?;
        for _ in 0..64 {
            let id = take(&mut rest, 1)?[0];
            let n = if major == 3 {
                usize::from(le16(take(&mut rest, 2)?, 0)?)
            } else {
                le32(take(&mut rest, 4)?, 0)? as usize
            };
            let field = take(&mut rest, n)?;
            match id {
                0 => return Some(()),
                2 => match u128::from_be_bytes(field.try_into().ok()?) {
                    0x31c1f2e6bf714350be5805216afc5aff => {
                        self.aes("KeePass cipher", "AES-CBC", 256)?
                    }
                    0xd6038a2b8b6f4cb5a524339a31dbb59a => {
                        self.choice("KeePass cipher", "ChaCha20", Some("256"), &[])
                    }
                    0xad68f29f576f4bb9a36ad47af965346c => {
                        self.choice("KeePass cipher", "Twofish", Some("256"), &[])
                    }
                    _ => return None,
                },
                6 if major == 3 => self.aes_kdf(le64(field)?),
                11 if major == 4 => self.dictionary(field)?,
                _ => {}
            }
        }
        None
    }
    fn aes_kdf(&mut self, n: u64) {
        self.choice(
            "KeePass AES-KDF",
            "AES-ECB",
            Some("256"),
            &[("iterations", n)],
        );
    }
    fn dictionary(&mut self, mut d: &[u8]) -> Option<()> {
        if take(&mut d, 2)?[1] != 1 {
            return None;
        }
        let (mut id, mut rounds, mut memory, mut passes, mut lanes) =
            (None, None, None, None, None);
        for _ in 0..32 {
            let typ = take(&mut d, 1)?[0];
            if typ == 0 {
                let name = match id? {
                    0xc9d9f39a628a4460bf740d08c18a4fea => {
                        self.aes_kdf(rounds?);
                        return Some(());
                    }
                    0xef636ddf8c29444b91f7a9a403e30a0c => "Argon2",
                    0x9e298b1956db4773b23dfc3ec6f0a1e6 => "Argon2id",
                    _ => return None,
                };
                self.choice(
                    "KeePass KDF",
                    name,
                    None,
                    &[
                        ("passes", passes?),
                        ("memory-kib", memory?),
                        ("lanes", lanes?),
                    ],
                );
                return Some(());
            }
            let key_len = le32(take(&mut d, 4)?, 0)? as usize;
            let key = take(&mut d, key_len)?;
            let size = le32(take(&mut d, 4)?, 0)? as usize;
            let data = take(&mut d, size)?;
            match (typ, key) {
                (0x42, b"$UUID") => id = Some(u128::from_be_bytes(data.try_into().ok()?)),
                (5, b"R") => rounds = Some(le64(data)?),
                (5, b"I") => passes = Some(le64(data)?),
                (5, b"M") => memory = Some(le64(data)? / 1024),
                (4, b"P") if size == 4 => lanes = Some(u64::from(le32(data, 0)?)),
                _ => {}
            }
        }
        None
    }

    // MS-OFFCRYPTO EncryptionInfo, Standard and Agile.
    fn office(&mut self, b: &[u8]) -> Option<()> {
        match (le16(b, 0)?, le16(b, 2)?) {
            (3 | 4, 2) if le32(b, 8)? >= 32 && le32(b, 24)? == 0x8004 => {
                let bits = match le32(b, 20)? {
                    0x660e => 128,
                    0x660f => 192,
                    0x6610 => 256,
                    _ => return None,
                };
                if le32(b, 28)? != bits {
                    return None;
                }
                self.aes("Office Standard", "AES-ECB", bits.into())?;
                self.hash("Office Standard", "SHA1", Some(50000))
            }
            (4, 4) if le32(b, 4)? == 64 => {
                let mut package = false;
                for event in Xml::new(std::str::from_utf8(b.get(8..)?).ok()?) {
                    let Event::Open {
                        name, attributes, ..
                    } = event.ok()?
                    else {
                        continue;
                    };
                    let value = |key: &str| {
                        attributes
                            .iter()
                            .find(|a| a.name == key)
                            .map(|a| a.value.as_str())
                    };
                    match name.rsplit(':').next()? {
                        "keyData" if value("cipherAlgorithm") == Some("AES") => {
                            let mode = match value("cipherChaining")? {
                                "ChainingModeCBC" => "AES-CBC",
                                "ChainingModeCFB" => "AES-CFB",
                                _ => return None,
                            };
                            self.aes(
                                "Office Agile package",
                                mode,
                                value("keyBits")?.parse().ok()?,
                            )?;
                            package = true;
                        }
                        "encryptedKey" if value("spinCount").is_some() => {
                            self.hash(
                                "Office Agile spinCount",
                                value("hashAlgorithm")?,
                                Some(value("spinCount")?.parse().ok()?),
                            )?;
                        }
                        _ => {}
                    }
                }
                package.then_some(())
            }
            _ => None,
        }
    }
}

// Only an indirect encryption dictionary reached from the final trailer or
// XRef stream counts. Never search the document for cipher names.
fn pdf_dictionary(b: &[u8]) -> Option<&[u8]> {
    let last = b.len().saturating_sub(1024);
    let at = last + b[last..].windows(9).rposition(|w| w == b"startxref")?;
    let offset = decimal(
        b[at + 9..]
            .trim_ascii_start()
            .split(u8::is_ascii_whitespace)
            .next()?,
    )?;
    let index = b.get(offset..at)?;
    let trailer = if index.starts_with(b"xref") {
        let start = index.windows(7).rposition(|w| w == b"trailer")?;
        index.get(start + 7..)?
    } else {
        let head = &index[..index.len().min(65536)];
        let dict = &head[..head.windows(6).position(|w| w == b"stream")?];
        if pdf_value(dict, b"Type")? != b"/XRef" {
            return None;
        }
        dict
    };
    let pos = trailer.windows(8).position(|w| w == b"/Encrypt")?;
    let mut reference = trailer[pos + 8..]
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty());
    let id = decimal(reference.next()?)?;
    let generation = decimal(reference.next()?)?;
    if !matches!(reference.next()?, [b'R'] | [b'R', b'/' | b'>', ..]) {
        return None;
    }
    let marker = format!("{id} {generation} obj");
    let before = b.get(..offset)?;
    let mut objects = before
        .split_inclusive(|&x| x == b'\n' || x == b'\r')
        .scan(0usize, |pos, line| {
            let at = *pos;
            *pos += line.len();
            Some((at, line))
        })
        .filter(|(_, line)| {
            line.trim_ascii_start()
                .strip_prefix(marker.as_bytes())
                .and_then(|v| v.first())
                .is_some_and(|c| c.is_ascii_whitespace() || *c == b'<')
        })
        .map(|(at, _)| at);
    let start = objects.next()?;
    if objects.next().is_some() {
        return None;
    }
    // With no xref decoding, a line in a stream is not a safe object boundary.
    let prefix = before[..start].trim_ascii_end();
    if !(prefix.ends_with(b"endobj") || prefix.starts_with(b"%PDF-") && !prefix.contains(&b'\n')) {
        return None;
    }
    let head = &before[start..before.len().min(start + 65536)];
    let end = head.windows(6).position(|w| w == b"endobj")?;
    Some(&head[..end])
}

fn decimal(b: &[u8]) -> Option<usize> {
    if b.len() > 10 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn pdf_value<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let delimiter = |c: &u8| c.is_ascii_whitespace() || b"/<>[]()%".contains(c);
    let mut positions = dict
        .windows(key.len() + 2)
        .enumerate()
        .filter(|(_, w)| w[0] == b'/' && w[1..].starts_with(key) && delimiter(w.last().unwrap()));
    let (start, _) = positions.next()?;
    if positions.next().is_some() {
        return None;
    }
    let rest = dict[start + key.len() + 1..].trim_ascii_start();
    let skip = usize::from(rest.starts_with(b"/"));
    let n = rest[skip..].iter().position(delimiter)?;
    Some(&rest[..skip + n])
}

impl Inventory<'_> {
    fn pdf(&mut self, d: &[u8]) -> Option<()> {
        if pdf_value(d, b"Filter")? != b"/Standard" {
            return None;
        }
        let v = pdf_value(d, b"V")?;
        let r = pdf_value(d, b"R")?;
        match (v, r) {
            (b"1", b"2") => self.choice("PDF Standard R2", "RC4", Some("40"), &[]),
            (b"2", b"3") => {
                let bits = match pdf_value(d, b"Length")? {
                    b"40" => "40",
                    b"128" => "128",
                    _ => return None,
                };
                self.choice("PDF Standard R3", "RC4", Some(bits), &[]);
            }
            (b"4", b"4") if pdf_value(d, b"CFM") == Some(b"/AESV2") => {
                self.aes("PDF AESV2", "AES-CBC", 128)?
            }
            (b"4", b"4") if pdf_value(d, b"CFM") == Some(b"/V2") => {
                self.choice("PDF V2", "RC4", None, &[])
            }
            (b"5", b"5" | b"6") if pdf_value(d, b"CFM") == Some(b"/AESV3") => {
                self.aes("PDF AESV3", "AES-CBC", 256)?
            }
            _ => return None,
        }
        match r {
            b"2" | b"3" | b"4" => self.choice("PDF Standard password hash", "MD5", None, &[]),
            b"5" => self.hash("PDF Standard R5", "SHA256", None)?,
            // R6 chooses additional hashes and a stopping point at runtime.
            b"6" => self.hash("PDF Standard R6 initial hash", "SHA256", None)?,
            _ => {}
        }
        Some(())
    }
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<bool, &'static str> {
    let b = file.bytes;
    let path = file.path;
    let mut inventory = Inventory { into, path };
    let reason = if b.starts_with(b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5") {
        file.budget.spend(b.len().min(1 << 20)).ok_or(SPENT)?;
        if inventory.keepass(&b[..b.len().min(1 << 20)]).is_none() {
            inventory.into.missed(path, UNKNOWN)
        }
        "is an encrypted KeePass database"
    } else if file.name() == "EncryptionInfo"
        && matches!(le16(b, 0), Some(3 | 4))
        && matches!(le16(b, 2), Some(2 | 4))
    {
        if b.len() <= 1 << 20 {
            file.budget.spend(b.len()).ok_or(SPENT)?;
            if inventory.office(b).is_none() {
                inventory.into.missed(path, UNKNOWN)
            }
        } else {
            inventory.into.missed(path, UNKNOWN)
        }
        "describes an encrypted Office document"
    } else if b.starts_with(b"%PDF-") {
        file.budget.spend(b.len()).ok_or(SPENT)?;
        let Some(d) = pdf_dictionary(b) else {
            if b.windows(9)
                .any(|w| &w[..8] == b"/Encrypt" && (w[8].is_ascii_whitespace() || w[8] == b'<'))
            {
                inventory.into.missed(
                    path,
                    "has a PDF encryption reference that could not be resolved",
                );
                return Ok(true);
            }
            return Ok(false);
        };
        if inventory.pdf(d).is_none() {
            inventory.into.missed(path, UNKNOWN)
        }
        "is an encrypted PDF"
    } else {
        return Ok(false);
    };
    inventory.into.missed(path, reason);
    Ok(true)
}

//! Offline machine policy only. REGF v1.3–1.6 (libregf format specification,
//! base block, hive bins, key nodes, subkey lists and DWORD values). Use only
//! stable cells. Never replay logs or enumerate values of unrelated keys.
use super::{powershell::schannel, Cryptography, File, Reader};
use crate::{Budget, SPENT};
use std::collections::{HashMap, HashSet};

type Status<T = ()> = Result<T, &'static str>;
const BAD: &str = "has a damaged or unsupported machine policy hive";
const LIMIT: &str = "has too many policy cells or nested hive indexes";
const ONLY: &str = "only selected SYSTEM and SOFTWARE policy paths are read";
const UNKNOWN: &str = "does not identify the algorithms selected at runtime";

enum Policy {
    Fips,
    Strong,
}
impl Policy {
    fn report(&self, reader: &mut Reader, number: u32, line: u32) {
        let label = match (self, number) {
            (Self::Fips, 0) => "FIPS policy disabled",
            (Self::Fips, _) => "FIPS policy enabled",
            (Self::Strong, 0) => "SchUseStrongCrypto disabled",
            (Self::Strong, _) => "SchUseStrongCrypto enabled",
        };
        reader.missed(label, line, UNKNOWN)
    }
}

pub(super) fn exported(
    reader: &mut Reader,
    path: &str,
    name: &str,
    value: &str,
    line: u32,
) -> bool {
    if path.len() > 512 || value.len() > 14 {
        return false;
    }
    let Some(raw) = value.strip_prefix("dword:") else {
        return false;
    };
    let Ok(number) = u32::from_str_radix(raw, 16) else {
        return false;
    };
    let path = path.to_ascii_lowercase();
    let Some(path) = path
        .strip_prefix("hkey_local_machine\\")
        .or_else(|| path.strip_prefix("hklm\\"))
    else {
        return false;
    };
    let policy = if path == r"system\currentcontrolset\control\lsa\fipsalgorithmpolicy"
        && name.eq_ignore_ascii_case("Enabled")
    {
        Policy::Fips
    } else if name.eq_ignore_ascii_case("SchUseStrongCrypto")
        && matches!(
            path,
            r"software\microsoft\.netframework\v2.0.50727"
                | r"software\microsoft\.netframework\v4.0.30319"
                | r"software\wow6432node\microsoft\.netframework\v2.0.50727"
                | r"software\wow6432node\microsoft\.netframework\v4.0.30319"
        )
    {
        Policy::Strong
    } else {
        return false;
    };
    policy.report(reader, number, line);
    true
}
fn word(d: &[u8], at: usize) -> Status<u16> {
    Ok(u16::from_le_bytes(
        *d.get(at..).and_then(|s| s.first_chunk()).ok_or(BAD)?,
    ))
}
fn long(d: &[u8], at: usize) -> Status<u32> {
    Ok(u32::from_le_bytes(
        *d.get(at..).and_then(|s| s.first_chunk()).ok_or(BAD)?,
    ))
}

struct Hive<'a> {
    budget: &'a Budget,
    cells: HashMap<u32, &'a [u8]>,
    seen: HashSet<u32>,
}

impl<'a> Hive<'a> {
    // Record allocated boundaries only. No cell payloads are decoded at this stage.
    fn open(budget: &'a Budget, data: &'a [u8]) -> Status<Self> {
        let head = data.get(..4096).ok_or(BAD)?;
        if long(head, 4)? != long(head, 8)?
            || long(head, 20)? != 1
            || !matches!(long(head, 24)?, 3..=6)
            || long(head, 28)? != 0
            || long(head, 32)? != 1
        {
            return Err(BAD);
        }
        let sum = head[..508]
            .as_chunks::<4>()
            .0
            .iter()
            .fold(0u32, |a, &c| a ^ u32::from_le_bytes(c));
        let checksum = match sum {
            0 => 1,
            u32::MAX => u32::MAX - 1,
            n => n,
        };
        if long(head, 508)? != checksum {
            return Err(BAD);
        }
        let bins = data[4096..].get(..long(head, 40)? as usize).ok_or(BAD)?;
        let mut cells = HashMap::new();
        let mut at = 0;
        let mut count = 0;
        while at < bins.len() {
            let bin = &bins[at..];
            if !bin.starts_with(b"hbin") || long(bin, 4)? as usize != at {
                return Err(BAD);
            }
            let size = long(bin, 8)? as usize;
            if size == 0 || !size.is_multiple_of(4096) || size > bin.len() {
                return Err(BAD);
            }
            let end = at + size;
            at += 32;
            while at < end {
                count += 1;
                if count > 1 << 20 {
                    return Err(LIMIT);
                }
                budget.spend(64).ok_or(SPENT)?;
                let length = long(bins, at)? as i32;
                let n = length.unsigned_abs() as usize;
                if n == 0 || !n.is_multiple_of(8) || n > end - at {
                    return Err(BAD);
                }
                if length < 0 {
                    cells.insert(at as u32, &bins[at + 4..at + n]);
                }
                at += n;
            }
        }
        Ok(Self {
            budget,
            cells,
            seen: HashSet::new(),
        })
    }
    fn cell(&mut self, id: u32) -> Status<&'a [u8]> {
        if self.seen.len() >= 32768 {
            return Err(LIMIT);
        }
        self.budget.spend(128).ok_or(SPENT)?;
        if !self.seen.insert(id) {
            return Err(BAD);
        }
        self.cells.get(&id).copied().ok_or(BAD)
    }
    fn label(&self, cell: &[u8], key: bool) -> Status<String> {
        let (base, len, compressed) = if key {
            (76, word(cell, 72)?, word(cell, 2)? & 0x20 != 0)
        } else {
            (20, word(cell, 2)?, word(cell, 16)? & 1 != 0)
        };
        if len > 1024 {
            return Err(LIMIT);
        }
        let bytes = cell.get(base..base + usize::from(len)).ok_or(BAD)?;
        self.budget.spend(bytes.len()).ok_or(SPENT)?;
        let mut name = String::new();
        if !compressed && !bytes.len().is_multiple_of(2) {
            return Err(BAD);
        }
        for unit in bytes.chunks(if compressed { 1 } else { 2 }) {
            if !unit[0].is_ascii()
                || unit[0].is_ascii_control()
                || unit[0] == b'\\'
                || unit.get(1).is_some_and(|&b| b != 0)
            {
                return Ok(String::new());
            }
            name.push(char::from(unit[0].to_ascii_lowercase()));
        }
        Ok(name)
    }
    fn list(&mut self, id: u32, depth: usize, out: &mut Vec<u32>) -> Status {
        if depth >= 8 {
            return Err(LIMIT);
        }
        let d = self.cell(id)?;
        let sig = d.get(..2).ok_or(BAD)?;
        let stride = match sig {
            b"lh" | b"lf" => 8,
            b"li" | b"ri" => 4,
            _ => return Err(BAD),
        };
        let count = usize::from(word(d, 2)?);
        if count > 4096 || out.len() + count > 4096 {
            return Err(LIMIT);
        }
        self.budget.spend(count * 16).ok_or(SPENT)?;
        for i in 0..count {
            let child = long(d, 4 + i * stride)?;
            if sig == b"ri" {
                self.list(child, depth + 1, out)?
            } else {
                out.push(child)
            }
        }
        Ok(())
    }
    fn children(&mut self, parent: u32, node: &[u8]) -> Status<HashMap<String, (u32, &'a [u8])>> {
        let mut result = HashMap::new();
        let n = long(node, 20)? as usize;
        if n == 0 {
            return Ok(result);
        }
        if n > 4096 {
            return Err(LIMIT);
        }
        let mut ids = vec![];
        self.list(long(node, 28)?, 0, &mut ids)?;
        if ids.len() != n {
            return Err(BAD);
        }
        for id in ids {
            let child = self.cell(id)?;
            if !child.starts_with(b"nk") || long(child, 16)? != parent {
                return Err(BAD);
            }
            let name = self.label(child, true)?;
            if !name.is_empty() && result.insert(name, (id, child)).is_some() {
                return Err(BAD);
            }
        }
        Ok(result)
    }
    // A single exact setting on an allowed terminal key. Only after the name
    // and type match do we look at the four bytes of data or their offset.
    fn number(&mut self, node: &[u8], wanted: &str) -> Status<Option<u32>> {
        let n = long(node, 36)? as usize;
        if n == 0 {
            return Ok(None);
        }
        if n > 1024 {
            return Err(LIMIT);
        }
        let ids = self.cell(long(node, 40)?)?;
        let mut value = None;
        for i in 0..n {
            let v = self.cell(long(ids, i * 4)?)?;
            if !v.starts_with(b"vk") {
                return Err(BAD);
            }
            if self.label(v, false)? != wanted {
                continue;
            }
            if value.is_some() || long(v, 12)? != 4 {
                return Err(BAD);
            }
            value = Some(match long(v, 4)? {
                0x80000004 => long(v, 8)?,
                4 => long(self.cell(long(v, 8)?)?, 0)?,
                _ => return Err(BAD),
            });
        }
        Ok(value)
    }
    fn policies(&mut self, reader: &mut Reader, node: (u32, &[u8]), path: &str) -> Status {
        let (id, nk) = node;
        if path == "control\\lsa\\fipsalgorithmpolicy" {
            if let Some(value) = self.number(nk, "enabled")? {
                Policy::Fips.report(reader, value, 0)
            }
            return Ok(());
        }
        if matches!(
            path,
            r"microsoft\.netframework\v2.0.50727" | r"microsoft\.netframework\v4.0.30319"
        ) {
            if let Some(value) = self.number(nk, "schusestrongcrypto")? {
                Policy::Strong.report(reader, value, 0)
            }
            return Ok(());
        }
        if let Some(tail) = path.strip_prefix(r"control\securityproviders\schannel\") {
            let leaf = tail.strip_prefix("ciphers\\").is_some()
                || tail
                    .strip_prefix("protocols\\")
                    .is_some_and(|s| s.contains('\\'));
            if leaf {
                if let Some(value) = self.number(nk, "enabled")? {
                    self.budget
                        .spend(512 + reader.file.path.len())
                        .ok_or(SPENT)?;
                    schannel(reader, path, "Enabled", &format!("{value:08x}"), 0)
                }
                return Ok(());
            }
        }
        for (name, child) in self.children(id, nk)? {
            let allowed = match path {
                "control" => matches!(name.as_str(), "lsa" | "securityproviders"),
                "control\\lsa" => name == "fipsalgorithmpolicy",
                "control\\securityproviders" => name == "schannel",
                r"control\securityproviders\schannel" => {
                    matches!(name.as_str(), "protocols" | "ciphers")
                }
                r"control\securityproviders\schannel\protocols" => matches!(
                    name.as_str(),
                    "tls 1.0" | "tls 1.1" | "tls 1.2" | "tls 1.3" | "ssl 2.0" | "ssl 3.0"
                ),
                r"control\securityproviders\schannel\ciphers" => matches!(
                    name.as_str(),
                    "aes 128/128"
                        | "aes 256/256"
                        | "rc4 128/128"
                        | "rc4 40/128"
                        | "rc4 56/128"
                        | "rc4 64/128"
                        | "triple des 168"
                        | "des 56/56"
                        | "rc2 128/128"
                        | "rc2 40/128"
                        | "rc2 56/128"
                        | "null"
                ),
                "microsoft" => name == ".netframework",
                r"microsoft\.netframework" => matches!(name.as_str(), "v2.0.50727" | "v4.0.30319"),
                p if p.starts_with(r"control\securityproviders\schannel\protocols\") => {
                    matches!(name.as_str(), "server" | "client")
                }
                _ => false,
            };
            if allowed {
                self.policies(reader, child, &format!("{path}\\{name}"))?
            }
        }
        Ok(())
    }
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Status {
    let system = file.name().eq_ignore_ascii_case("SYSTEM");
    if !system && !file.name().eq_ignore_ascii_case("SOFTWARE") {
        return Err(ONLY);
    }
    let mut hive = Hive::open(file.budget, file.bytes)?;
    let id = long(file.bytes, 36)?;
    let root = hive.cell(id)?;
    if !root.starts_with(b"nk") || word(root, 2)? & 4 == 0 {
        return Err(BAD);
    }
    let name = hive.label(root, true)?;
    if name != file.name().to_ascii_lowercase() && !matches!(name.as_str(), "root" | "$$$proto.hiv")
    {
        return Err(ONLY);
    }
    let nodes = hive.children(id, root)?;
    let mut reader = Reader {
        into,
        file,
        before: 0,
        flat: false,
        caller: None,
        source: None,
        depth: 0,
        installed: false,
        said: 0,
        next_key: 0,
        reason_limit: None,
    };
    if system {
        let select = nodes.get("select").ok_or(BAD)?;
        let current = hive
            .number(select.1, "current")?
            .filter(|n| (1..=999).contains(n))
            .ok_or(BAD)?;
        let &(parent, set) = nodes.get(&format!("controlset{current:03}")).ok_or(BAD)?;
        if let Some(&control) = hive.children(parent, set)?.get("control") {
            hive.policies(&mut reader, control, "control")?
        }
    } else {
        if let Some(&dotnet) = nodes.get("microsoft") {
            hive.policies(&mut reader, dotnet, "microsoft")?
        }
        if let Some(&(parent, wow)) = nodes.get("wow6432node") {
            if let Some(&dotnet) = hive.children(parent, wow)?.get("microsoft") {
                hive.policies(&mut reader, dotnet, "microsoft")?
            }
        }
    }
    Err(ONLY)
}

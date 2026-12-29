//! Evidence that survives .NET Native AOT and GraalVM Native Image.

use super::{
    names::{spelled, windows, WINDOWS_NAMES},
    Cryptography, Evidence, File, Names, NativeExtra, Occurrence,
};
use crate::{
    contains,
    crypto::algorithms::{hash, hmac, named, tls, Algorithm},
    mark, turned, Budget, Look, SPENT,
};
use aho_corasick::AhoCorasick;
use flate2::bufread::GzDecoder;
use object::{BinaryFormat, FileKind, Object, ObjectKind, ObjectSection, ObjectSegment};
use serde::Deserialize;
use std::{collections::BTreeSet, io::Read, ops::Range, sync::LazyLock};

static HEAP_NAME: [u8; 8] = turned(b".svm_hea");
static IMAGE: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::new([&b"\x7fELF"[..], b"MZ"]).expect("fixed image marks"));
static RUNTIME: LazyLock<AhoCorasick> = LazyLock::new(|| {
    static RTR: [u8; 4] = turned(b"RTR\0");
    static JAVA_VERSION: [u8; 36] = turned(b"com.oracle.svm.core.VM.Java.Version\0");
    static TARGET_PLATFORM: [u8; 39] = turned(b"com.oracle.svm.core.VM.Target.Platform\0");
    AhoCorasick::new([
        &mark(&RTR)[..],
        &mark(&JAVA_VERSION)[..],
        &mark(&TARGET_PLATFORM)[..],
        &mark(&HEAP_NAME)[..],
    ])
    .expect("fixed runtime marks")
});
static SHIM: [u8; 13] = turned(b"CryptoNative_");
static JAVA: LazyLock<AhoCorasick> = LazyLock::new(|| {
    static SUN: [u8; 22] = turned(b"sun.security.provider.");
    static JCE: [u8; 24] = turned(b"com.sun.crypto.provider.");
    AhoCorasick::new([&mark(&SUN)[..], &mark(&JCE)[..]]).expect("fixed provider prefixes")
});
const UNOWNED: &str = "has runtime metadata whose owning image could not be read";
const OCSP_RESPONSE_SHIMS: &[&str] = &[
    "X509ChainGetCachedOcspStatus",
    "X509ChainHasStapledOcsp",
    "X509ChainVerifyOcsp",
    "X509DecodeOcspToExpiration",
];

#[derive(Default)]
struct Runtimes {
    dotnet: Option<Dotnet>,
    graal: bool,
    loaded: Vec<Range<usize>>,
    embedded: Vec<Range<usize>>,
    unowned: bool,
}

struct Dotnet {
    frozen: Option<Range<u64>>,
    /// Other bytes look like a module header too, and only one of them can be it.
    is_unsure: bool,
    loaded: Vec<Range<usize>>,
    embedded: Vec<Range<usize>>,
}

/// Read the module table from loadable bytes, even in an ELF without sections.
fn identify(object: &object::File, file: &File) -> Result<Runtimes, &'static str> {
    let mut runtimes = Runtimes::default();
    if !matches!(object.format(), BinaryFormat::Elf | BinaryFormat::Pe)
        || !object.is_little_endian()
    {
        return Ok(runtimes);
    }
    file.budget
        .begin_aot(file.bytes.len().saturating_mul(5).saturating_add(4096));
    file.budget.spend_aot(file.bytes.len()).ok_or(SPENT)?;
    if !RUNTIME.is_match(file.bytes) {
        return Ok(runtimes);
    }
    let embedded = embedded_images(file)?;
    for range in &embedded {
        file.budget.spend_aot(range.len()).ok_or(SPENT)?;
        if RUNTIME.is_match(&file.bytes[range.clone()]) {
            runtimes.unowned = true;
            break;
        }
    }
    runtimes.loaded = loaded_ranges(object, file, &embedded)?;
    let (mut version, mut platform) = (false, false);
    for range in &runtimes.loaded {
        let bytes = &file.bytes[range.clone()];
        file.budget.spend_aot(bytes.len()).ok_or(SPENT)?;
        for hit in RUNTIME.find_iter(bytes) {
            file.budget.spend_aot(16).ok_or(SPENT)?;
            match hit.pattern().as_usize() {
                0 => {
                    let found = module(&bytes[hit.start()..], object.is_64(), file)?;
                    if let (Some(first), Some(_)) = (&mut runtimes.dotnet, &found) {
                        first.is_unsure = true;
                    }
                    runtimes.dotnet = runtimes.dotnet.or(found);
                }
                1 => version = true,
                2 => platform = true,
                _ => {}
            }
        }
    }
    runtimes.graal = version && platform;
    // Older images can still name their heap even if they lack these properties.
    // Look for the spelling before following the section-name table.
    if !runtimes.graal {
        file.budget.spend_aot(file.bytes.len()).ok_or(SPENT)?;
        if contains(file.bytes, &mark(&HEAP_NAME)) {
            runtimes.graal = section(object, file, &embedded, is_heap)?.is_some();
        }
    }
    if let Some(dotnet) = &mut runtimes.dotnet {
        dotnet.loaded.clone_from(&runtimes.loaded);
        dotnet.embedded.clone_from(&embedded);
    }
    runtimes.embedded = embedded;
    Ok(runtimes)
}

fn embedded_images(file: &File) -> Result<Vec<Range<usize>>, &'static str> {
    let mut images: Vec<Range<usize>> = Vec::new();
    file.budget.spend_aot(file.bytes.len()).ok_or(SPENT)?;
    for marker in IMAGE.find_iter(file.bytes) {
        let start = marker.start();
        if start == 0 || images.last().is_some_and(|image| start < image.end) {
            continue;
        }
        file.budget.spend_aot(32).ok_or(SPENT)?;
        let data = &file.bytes[start..];
        if !matches!(
            FileKind::parse(data),
            Ok(FileKind::Elf32 | FileKind::Elf64 | FileKind::Pe32 | FileKind::Pe64)
        ) {
            continue;
        }
        file.budget.spend_aot(data.len()).ok_or(SPENT)?;
        let image = object::File::parse(data).map_err(|_| UNOWNED)?;
        if !matches!(image.kind(), ObjectKind::Executable | ObjectKind::Dynamic)
            || image.segments().next().is_none()
        {
            continue;
        }
        let ranges = image.segments().map(|part| part.file_range());
        let sections = image.sections().filter_map(|part| part.file_range());
        let mut end = 0;
        for (at, size) in ranges.chain(sections) {
            file.budget.spend_aot(32).ok_or(SPENT)?;
            if size != 0 {
                end = end.max(at.checked_add(size).ok_or(UNOWNED)?);
            }
        }
        let length = usize::try_from(end).map_err(|_| UNOWNED)?;
        if length == 0 || length > data.len() {
            return Err(UNOWNED);
        }
        if images.len() >= 128 {
            return Err(SPENT);
        }
        images.push(start..start + length);
    }
    Ok(images)
}

fn loaded_ranges(
    object: &object::File,
    file: &File,
    embedded: &[Range<usize>],
) -> Result<Vec<Range<usize>>, &'static str> {
    let mut ranges = Vec::new();
    for segment in object.segments() {
        file.budget.spend_aot(32).ok_or(SPENT)?;
        let Ok(data) = segment.data() else {
            continue;
        };
        let mut start = usize::try_from(segment.file_range().0).map_err(|_| UNOWNED)?;
        let end = start.checked_add(data.len()).ok_or(UNOWNED)?;
        if end > file.bytes.len() {
            return Err(UNOWNED);
        }
        let first = embedded.partition_point(|image| image.end <= start);
        for image in embedded[first..]
            .iter()
            .take_while(|image| image.start < end)
        {
            file.budget.spend_aot(32).ok_or(SPENT)?;
            if start < image.start {
                ranges.push(start..image.start);
            }
            start = image.end;
        }
        if start < end {
            ranges.push(start..end);
        }
        if ranges.len() > 4096 {
            return Err(SPENT);
        }
    }
    Ok(ranges)
}

/// Native AOT module headers differ from the ReadyToRun headers in CLI assemblies.
fn module(bytes: &[u8], wide: bool, file: &File) -> Result<Option<Dotnet>, &'static str> {
    let Some(header) = bytes.first_chunk::<16>() else {
        return Ok(None);
    };
    let major = u16::from_le_bytes([header[4], header[5]]);
    let count = usize::from(u16::from_le_bytes([header[12], header[13]]));
    let width = if wide { 8 } else { 4 };
    let row = 8 + width * 2;
    if major < 8 || header[14] as usize != row || header[15] != 1 || !(2..=128).contains(&count) {
        return Ok(None);
    }
    let Some(table) = bytes.get(16..16 + count * row) else {
        return Ok(None);
    };
    file.budget.spend_aot(table.len()).ok_or(SPENT)?;
    let mut previous = 0;
    let mut manager = false;
    let mut frozen = None;
    let mut has_frozen = false;
    for entry in table.chunks_exact(row) {
        let id = u32::from_le_bytes(entry[..4].try_into().expect("section ID"));
        if !(200..400).contains(&id) || previous >= id {
            return Ok(None);
        }
        previous = id;
        if id == 204 {
            manager = true;
        }
        if id == 206 {
            has_frozen = true;
            if entry[4] & 1 != 0 {
                let address = |at: usize| {
                    let mut raw = [0; 8];
                    raw[..width].copy_from_slice(&entry[at..at + width]);
                    u64::from_le_bytes(raw)
                };
                let (start, end) = (address(8), address(8 + width));
                frozen = (start != 0 && end > start).then_some(start..end);
            }
        }
    }
    Ok((manager && has_frozen).then_some(Dotnet {
        frozen,
        is_unsure: false,
        loaded: Vec::new(),
        embedded: Vec::new(),
    }))
}

fn is_heap(name: &str) -> bool {
    matches!(name, ".svm_heap" | ".svm_hea")
}

fn section<'a>(
    object: &object::File<'a>,
    file: &File,
    embedded: &[Range<usize>],
    accept: impl Fn(&str) -> bool,
) -> Result<Option<&'a [u8]>, &'static str> {
    for section in object.sections() {
        file.budget.spend_aot(32).ok_or(SPENT)?;
        let name = section.name();
        file.budget
            .spend_aot(name.map_or(file.bytes.len(), str::len))
            .ok_or(SPENT)?;
        if name.is_ok_and(&accept) {
            if let Some((start, size)) = section.file_range() {
                own_range(start, size, embedded)?;
            }
            return Ok(Some(section.data().unwrap_or_default()));
        }
    }
    Ok(None)
}

fn data_at<'a>(
    object: &object::File<'a>,
    address: u64,
    length: usize,
    embedded: &[Range<usize>],
    mut spend: impl FnMut(usize) -> Option<()>,
) -> Result<Option<&'a [u8]>, &'static str> {
    for segment in object.segments() {
        spend(32).ok_or(SPENT)?;
        let Some(at) = address.checked_sub(segment.address()) else {
            continue;
        };
        let Ok(at) = usize::try_from(at) else {
            continue;
        };
        if let Some(data) = segment
            .data()
            .ok()
            .and_then(|bytes| bytes.get(at..))
            .and_then(|bytes| bytes.get(..length))
        {
            let start = segment
                .file_range()
                .0
                .checked_add(at as u64)
                .ok_or(UNOWNED)?;
            own_range(start, length as u64, embedded)?;
            return Ok(Some(data));
        }
    }
    Ok(None)
}

fn own_range(start: u64, length: u64, embedded: &[Range<usize>]) -> Result<(), &'static str> {
    let start = usize::try_from(start).map_err(|_| UNOWNED)?;
    let length = usize::try_from(length).map_err(|_| UNOWNED)?;
    let end = start.checked_add(length).ok_or(UNOWNED)?;
    let first = embedded.partition_point(|image| image.end <= start);
    if embedded.get(first).is_some_and(|image| image.start < end) {
        return Err(UNOWNED);
    }
    Ok(())
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    names: &Names,
) -> Look {
    let runtimes = identify(object, file)?;
    if runtimes.unowned {
        into.missed(file.path, UNOWNED);
    }
    if runtimes.dotnet.is_none() && !runtimes.graal {
        return Ok(());
    }
    file.budget
        .begin_aot(file.bytes.len().saturating_mul(8).saturating_add(8 << 20));
    let mut linked = BTreeSet::new();
    let mut candidates = BTreeSet::new();
    if let Some(dotnet) = runtimes.dotnet {
        into.missed(
            file.path,
            "has .NET Native AOT code, whose application calls are not read",
        );
        let result = if object.format() == BinaryFormat::Pe {
            read_frozen_cng(dotnet, into, file, object, names)
        } else {
            shims(into, file, names, &dotnet.loaded, &mut linked)
        };
        if let Err(why) = result {
            into.missed(file.path, why);
        }
    }
    if runtimes.graal {
        into.missed(
            file.path,
            "has GraalVM Native Image code, whose application calls are not read",
        );
        if let Err(why) = heap(file, &runtimes.loaded, &mut candidates) {
            into.missed(file.path, why);
        } else if let Err(why) = names.sbom.read(into, file, object, &runtimes.embedded) {
            into.missed(file.path, why);
        }
    }
    for (evidence, findings) in [
        (Evidence::Linked, linked),
        (Evidence::LibraryName, candidates),
    ] {
        for (algorithm, symbol) in findings {
            into.found_native_extra(
                algorithm,
                Occurrence {
                    evidence,
                    location: file.path.to_owned(),
                    line: None,
                    symbol,
                    caller: None,
                    source: None,
                },
                NativeExtra::Aot,
            );
        }
    }
    Ok(())
}

fn read_frozen_cng(
    dotnet: Dotnet,
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    names: &Names,
) -> Result<(), &'static str> {
    if names.cng.is_empty() {
        return Ok(());
    }
    const UNREAD: &str = "has a Native AOT frozen object region that is not available in the file";
    let work = Budget::of(file.bytes.len().saturating_mul(4).saturating_add(1));
    let region = dotnet.frozen.filter(|_| !dotnet.is_unsure).ok_or(UNREAD)?;
    let size = usize::try_from(region.end - region.start).map_err(|_| UNREAD)?;
    let bytes = data_at(object, region.start, size, &dotnet.embedded, |count| {
        work.spend(count)
    })?
    .ok_or(UNREAD)?;
    let names = cng_candidates(&work, bytes)?;
    if !names.is_empty() {
        into.note(
            file.path,
            "has Native AOT CNG names without a known provider argument",
        );
    }
    for name in names {
        for (algorithm, _) in windows(name) {
            into.found_native_extra(
                algorithm,
                Occurrence {
                    evidence: Evidence::LibraryName,
                    location: file.path.to_owned(),
                    line: None,
                    symbol: name.to_owned(),
                    caller: None,
                    source: None,
                },
                NativeExtra::Cng,
            );
        }
    }
    Ok(())
}

fn shims(
    into: &mut Cryptography,
    file: &File,
    names: &Names,
    loaded: &[Range<usize>],
    found: &mut BTreeSet<(Algorithm, String)>,
) -> Result<(), &'static str> {
    let prefix = mark(&SHIM);
    let prefix = std::str::from_utf8(&prefix).expect("ASCII prefix");
    let mut seen = BTreeSet::new();
    let mut unread = false;
    let mut add = |name: &str| {
        if let Some(suffix) = name.strip_prefix(prefix) {
            if !seen.contains(name) {
                let algorithm = shim(suffix);
                if !unread && unresolved_shim(suffix, algorithm.is_some()) {
                    unread = true;
                    into.missed(
                        file.path,
                        "has .NET Native AOT cryptography shims whose algorithms are not told",
                    );
                }
                if let Some(algorithm) = algorithm {
                    let name = super::super::name(name);
                    seen.insert(name.clone());
                    found.insert((algorithm, name));
                }
            }
        }
    };
    for name in names
        .calls
        .iter()
        .chain(&names.offers)
        .chain(names.has.keys())
    {
        file.budget.spend_aot(16).ok_or(SPENT)?;
        add(name);
    }
    let search = AhoCorasick::new([prefix]).expect("fixed shim prefix");
    for range in loaded {
        let bytes = &file.bytes[range.clone()];
        file.budget.spend_aot(bytes.len()).ok_or(SPENT)?;
        for hit in search.find_iter(bytes) {
            // NativeFormat writes short string lengths as a byte with its low bit clear.
            let Some(&size) = hit.start().checked_sub(1).and_then(|at| bytes.get(at)) else {
                continue;
            };
            file.budget.spend_aot(64).ok_or(SPENT)?;
            let len = usize::from(size / 2);
            if size & 1 == 0 && (prefix.len() + 1..=64).contains(&len) {
                if let Some(name) = bytes
                    .get(hit.start()..)
                    .and_then(|rest| rest.get(..len))
                    .and_then(|name| std::str::from_utf8(name).ok())
                {
                    add(name);
                }
            }
        }
    }
    Ok(())
}

fn shim(suffix: &str) -> Option<Algorithm> {
    // System.Security.Cryptography.Native entrypoints in .NET 10.0.1.
    if OCSP_RESPONSE_SHIMS.contains(&suffix) {
        return hash("SHA-1");
    }
    match suffix {
        "HkdfDeriveKey" | "HkdfExpand" | "HkdfExtract" => return named("HKDF"),
        "KbkdfHmacOneShot" => return named("SP800-108"),
        "MLDsaExportPublicKey"
        | "MLDsaExportSecretKey"
        | "MLDsaExportSeed"
        | "MLDsaGenerateKey"
        | "MLDsaGetPalId"
        | "MLDsaSignExternalMu"
        | "MLDsaSignPreEncoded"
        | "MLDsaSignPure"
        | "MLDsaVerifyExternalMu"
        | "MLDsaVerifyPreEncoded"
        | "MLDsaVerifyPure" => return named("ML-DSA"),
        "SlhDsaExportPublicKey"
        | "SlhDsaExportSecretKey"
        | "SlhDsaGenerateKey"
        | "SlhDsaGetPalId"
        | "SlhDsaSignPreEncoded"
        | "SlhDsaSignPure"
        | "SlhDsaVerifyPreEncoded"
        | "SlhDsaVerifyPure" => return named("SLH-DSA"),
        "GetX509Thumbprint"
        | "X509BuildOcspRequest"
        | "X509ChainBuildOcspRequest"
        | "X509IssuerNameHash" => return hash("SHA-1"),
        "Pbkdf2" => return named("PBKDF2"),
        "EvpPKeyCreateRsa" | "RsaDecrypt" | "RsaEncrypt" | "RsaGenerateKey" | "RsaSignHash"
        | "RsaVerifyHash" => return named("RSA"),
        "DsaGenerateKey"
        | "DsaKeyCreateByExplicitParameters"
        | "DsaSign"
        | "DsaVerify"
        | "EvpPkeyGetDsa"
        | "EvpPkeySetDsa" => return named("DSA"),
        "EcKeyCreateByExplicitParameters"
        | "EcKeyCreateByKeyParameters"
        | "EcKeyCreateByOid"
        | "EcKeyGenerateKey"
        | "EvpPkeyGetEcKey"
        | "EvpPkeySetEcKey" => return named("EC"),
        "EcDsaSignHash" | "EcDsaVerifyHash" => return named("ECDSA"),
        "EvpPKeyDeriveSecretAgreement" => return named("ECDH"),
        "HmacCreate" | "HmacCurrent" | "HmacFinal" | "HmacOneShot" | "HmacReset" | "HmacUpdate" => {
            return named("HMAC")
        }
        "SslAddClientCAs"
        | "SslAddExtraChainCert"
        | "SslCreate"
        | "SslCtxAddExtraChainCert"
        | "SslCtxCheckPrivateKey"
        | "SslCtxCreate"
        | "SslCtxSetAlpnSelectCb"
        | "SslCtxSetCaching"
        | "SslCtxSetCiphers"
        | "SslCtxSetDefaultOcspCallback"
        | "SslCtxSetEncryptionPolicy"
        | "SslCtxSetKeylogCallback"
        | "SslCtxSetProtocolOptions"
        | "SslCtxSetQuietShutdown"
        | "SslCtxUseCertificate"
        | "SslCtxUsePrivateKey"
        | "SslDoHandshake"
        | "SslGet0AlpnSelected"
        | "SslGetCertificate"
        | "SslGetClientCAList"
        | "SslGetCurrentCipherId"
        | "SslGetFinished"
        | "SslGetPeerCertChain"
        | "SslGetPeerCertificate"
        | "SslGetPeerFinished"
        | "SslGetServerName"
        | "SslGetSession"
        | "SslGetVersion"
        | "SslRead"
        | "SslRenegotiate"
        | "SslSessionGetHostname"
        | "SslSessionReused"
        | "SslSessionSetHostname"
        | "SslSetAcceptState"
        | "SslSetAlpnProtos"
        | "SslSetBio"
        | "SslSetClientCertCallback"
        | "SslSetClientSigalgs"
        | "SslSetConnectState"
        | "SslSetPostHandshakeAuth"
        | "SslSetQuietShutdown"
        | "SslSetSession"
        | "SslSetSigalgs"
        | "SslSetTlsExtHostName"
        | "SslSetVerifyPeer"
        | "SslShutdown"
        | "SslStapleOcsp"
        | "SslUseCertificate"
        | "SslUsePrivateKey"
        | "SslV2_3Method"
        | "SslWrite" => return Some(tls()),
        _ => {}
    }
    let evp = suffix.strip_prefix("Evp")?;
    match evp {
        "Md5" | "Sha1" | "Sha256" | "Sha384" | "Sha512" | "Sha3_256" | "Sha3_384" | "Sha3_512"
        | "Shake128" | "Shake256" => hash(evp),
        "Sha3" => named("SHA-3"),
        "ChaCha20Poly1305" => named("ChaCha20-Poly1305"),
        _ => {
            let (cipher, mode) = if let Some(aes) = evp.strip_prefix("Aes") {
                let (bits, mode) = aes.split_at_checked(3)?;
                if !matches!(bits, "128" | "192" | "256") {
                    return None;
                }
                evp.split_at_checked(evp.len() - mode.len())?
            } else if let Some(mode) = evp.strip_prefix("Des3") {
                ("3DES", mode)
            } else if let Some(mode) = evp.strip_prefix("Des") {
                ("DES", mode)
            } else {
                ("RC2", evp.strip_prefix("RC2")?)
            };
            if !matches!(
                mode,
                "Cbc" | "Ccm" | "Cfb8" | "Cfb64" | "Cfb128" | "Ecb" | "Gcm"
            ) {
                return None;
            }
            spelled(&format!("{cipher}-{mode}"))
                .first()
                .map(|one| one.0)
        }
    }
}

fn unresolved_shim(suffix: &str, known: bool) -> bool {
    OCSP_RESPONSE_SHIMS.contains(&suffix) || !known && !support_shim(suffix)
}

/// Exports that handle data, diagnostics or resource lifetime.
fn support_shim(suffix: &str) -> bool {
    const FAMILIES: &[&str] = &[
        "Asn1", "BigNum", "Bio", "Err", "GetX509", "Ocsp", "Pkcs7", "X509",
    ];
    if FAMILIES.iter().any(|family| suffix.starts_with(family)) {
        static EXPORTS: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
            include_str!("dotnet-10.0.1-exports.txt")
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect()
        });
        return !matches!(
            suffix,
            "GetX509Thumbprint"
                | "X509BuildOcspRequest"
                | "X509ChainBuildOcspRequest"
                | "X509IssuerNameHash"
                | "X509VerifyCert"
        ) && !OCSP_RESPONSE_SHIMS.contains(&suffix)
            && EXPORTS.contains(suffix);
    }
    matches!(
        suffix,
        "CheckX509Hostname"
            | "CheckX509IpAddress"
            | "CreateMemoryBio"
            | "D2IPkcs7Bio"
            | "DecodeOcspResponse"
            | "DecodePkcs7"
            | "DecodePkcs8PrivateKey"
            | "DecodeSubjectPublicKeyInfo"
            | "DecodeX509"
            | "DecodeX509Crl"
            | "DsaDestroy"
            | "DsaSizeP"
            | "DsaSizeQ"
            | "DsaSizeSignature"
            | "DsaUpRef"
            | "EcKeyDestroy"
            | "EcKeyGetCurveName2"
            | "EcKeyGetSize"
            | "EcKeyUpRef"
            | "EnableMemoryTracking"
            | "EncodeAsn1Integer"
            | "EncodeOcspRequest"
            | "EncodePkcs7"
            | "EncodePkcs8PrivateKey"
            | "EncodeSubjectPublicKeyInfo"
            | "EncodeX509"
            | "EncodeX509SubjectPublicKeyInfo"
            | "EnsureLibSslInitialized"
            | "EnsureOpenSslInitialized"
            | "EvpCipherCtxSetPadding"
            | "EvpCipherDestroy"
            | "EvpCipherGetAeadTag"
            | "EvpCipherGetCcmTag"
            | "EvpCipherGetGcmTag"
            | "EvpCipherSetAeadTag"
            | "EvpCipherSetCcmNonceLength"
            | "EvpCipherSetCcmTag"
            | "EvpCipherSetGcmNonceLength"
            | "EvpCipherSetGcmTag"
            | "EvpKdfFree"
            | "EvpMacCtxDup"
            | "EvpMacCtxFree"
            | "EvpMacCtxNew"
            | "EvpMacFree"
            | "EvpMdCtxCopyEx"
            | "EvpMdCtxDestroy"
            | "EvpMdSize"
            | "EvpPKeyBits"
            | "EvpPKeyFamily"
            | "EvpPKeyFromData"
            | "EvpPKeyGetEcCurveParameters"
            | "EvpPKeyGetEcGroupNid"
            | "EvpPKeyGetEcKeyParameters"
            | "EvpPKeyType"
            | "EvpPkeyCreate"
            | "EvpPkeyDestroy"
            | "EvpPkeyExtraHandleDestroy"
            | "ForEachTrackedAllocation"
            | "GetAsn1IntegerDerSize"
            | "GetAsn1StringBytes"
            | "GetBigNumBytes"
            | "GetDefaultSignatureAlgorithms"
            | "GetDsaParameters"
            | "GetECCurveParameters"
            | "GetECKeyParameters"
            | "GetMaxMdSize"
            | "GetMemoryBioSize"
            | "GetMemoryUse"
            | "GetObjectDefinitionByName"
            | "GetOcspRequestDerSize"
            | "GetOpenSslCipherSuiteName"
            | "GetPkcs7Certificates"
            | "GetPkcs7DerSize"
            | "GetPkcs8PrivateKeySize"
            | "GetSubjectPublicKeyInfoSize"
            | "HmacCopy"
            | "HmacDestroy"
            | "IsSignatureAlgorithmAvailable"
            | "IsSslRenegotiatePending"
            | "IsSslStateOK"
            | "LookupFriendlyNameByOid"
            | "NewX509Stack"
            | "ObjNid2Obj"
            | "ObjObj2Txt"
            | "ObjTxt2Nid"
            | "ObjTxt2Obj"
            | "OpenSslAvailable"
            | "OpenSslGetProtocolSupport"
            | "OpenSslVersionNumber"
            | "PemReadBioPkcs7"
            | "PemReadBioX509Crl"
            | "PemReadX509FromBio"
            | "PemReadX509FromBioAux"
            | "PemWriteBioX509Crl"
            | "PushX509StackField"
            | "ReadX509AsDerFromBio"
            | "RecursiveFreeX509Stack"
            | "RegisterLegacyAlgorithms"
            | "SetCiphers"
            | "SslCtxDestroy"
            | "SslCtxGetData"
            | "SslCtxRemoveSession"
            | "SslCtxSetData"
            | "SslDestroy"
            | "SslGetData"
            | "SslGetError"
            | "SslSessionFree"
            | "SslSessionGetData"
            | "SslSessionSetData"
            | "SslSetData"
            | "Tls13Supported"
            | "UpRefEvpPkey"
    )
}

pub(super) const CNG_OPEN: &str = "BCryptOpenAlgorithmProvider";
static CNG: LazyLock<AhoCorasick> = LazyLock::new(|| {
    let strings = WINDOWS_NAMES.iter().map(|(name, _)| {
        (name.len() as u32)
            .to_le_bytes()
            .into_iter()
            .chain(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes))
            .collect::<Vec<_>>()
    });
    AhoCorasick::new(strings).expect("fixed CNG names")
});

#[cfg(test)]
#[test]
fn runtime_exports_name_the_algorithms_they_provide() {
    for (export, algorithm) in [
        ("RsaEncrypt", "RSA"),
        ("EvpPKeyCreateRsa", "RSA"),
        ("DsaSign", "DSA"),
        ("EcKeyGenerateKey", "EC"),
        ("EcDsaSignHash", "ECDSA"),
        ("EvpPKeyDeriveSecretAgreement", "ECDH"),
        ("HmacOneShot", "HMAC"),
        ("SslDoHandshake", "TLS"),
        ("EvpSha3_256", "SHA3-256"),
        ("EvpSha3_384", "SHA3-384"),
        ("EvpSha3_512", "SHA3-512"),
        ("GetX509Thumbprint", "SHA-1"),
        ("X509BuildOcspRequest", "SHA-1"),
        ("X509ChainBuildOcspRequest", "SHA-1"),
        ("X509ChainGetCachedOcspStatus", "SHA-1"),
        ("X509ChainHasStapledOcsp", "SHA-1"),
        ("X509ChainVerifyOcsp", "SHA-1"),
        ("X509DecodeOcspToExpiration", "SHA-1"),
        ("X509IssuerNameHash", "SHA-1"),
    ] {
        assert_eq!(
            shim(export).map(|found| found.name),
            Some(algorithm),
            "{export}"
        );
    }
    assert!(shim("ErrClearError").is_none());
    assert!(shim("EvpKdfFetch").is_none());
}

#[cfg(test)]
#[test]
fn runtime_exports_with_an_unknown_algorithm_are_reported() {
    let file = File {
        bytes: include_bytes!("../../../tests/corpus/built/aot-layout-dotnet-linux"),
        path: "app",
        budget: &crate::Budget::of(1 << 20),
    };
    let object = object::File::parse(file.bytes).unwrap();
    let mut names = Names::read(&object, &file).unwrap();
    let mut into = Cryptography::new([]);
    names.calls.extend([
        "CryptoNative_ErrClearError".to_owned(),
        "CryptoNative_EvpCipherDestroy".to_owned(),
        "CryptoNative_EvpMdCtxDestroy".to_owned(),
    ]);
    read(&mut into, &file, &object, &names).unwrap();
    assert!(!into
        .unread
        .entries
        .keys()
        .any(|(reason, _)| reason.contains("shims whose algorithms")));

    for export in [
        "CryptoNative_EvpDigestOneShot",
        "CryptoNative_EvpCipherCreate2",
        "CryptoNative_GetRandomBytes",
        "CryptoNative_X509ChainGetCachedOcspStatus",
        "CryptoNative_X509ChainHasStapledOcsp",
        "CryptoNative_X509ChainVerifyOcsp",
        "CryptoNative_X509DecodeOcspToExpiration",
        "CryptoNative_X509FutureExport",
    ] {
        let mut into = Cryptography::new([]);
        names.calls.insert(export.to_owned());
        read(&mut into, &file, &object, &names).unwrap();
        assert!(
            into.unread
                .entries
                .keys()
                .any(|(reason, _)| reason.contains("shims whose algorithms")),
            "{export}"
        );
        names.calls.remove(export);
    }
}

fn cng_candidates(budget: &Budget, bytes: &[u8]) -> Result<BTreeSet<&'static str>, &'static str> {
    budget.spend(bytes.len()).ok_or(SPENT)?;
    let mut names = BTreeSet::new();
    for hit in CNG.find_iter(bytes) {
        budget.spend(16).ok_or(SPENT)?;
        names.insert(WINDOWS_NAMES[hit.pattern().as_usize()].0);
    }
    Ok(names)
}

#[cfg(test)]
#[test]
fn newer_runtime_exports_name_algorithm_families() {
    for (export, algorithm) in [
        ("HkdfDeriveKey", "HKDF"),
        ("HkdfExpand", "HKDF"),
        ("HkdfExtract", "HKDF"),
        ("MLDsaSignPure", "ML-DSA"),
        ("MLDsaGenerateKey", "ML-DSA"),
        ("SlhDsaVerifyPure", "SLH-DSA"),
        ("SlhDsaGenerateKey", "SLH-DSA"),
        ("KbkdfHmacOneShot", "SP800-108"),
    ] {
        let result = shim(export).unwrap_or_else(|| panic!("{export}"));
        assert_eq!(result.name, algorithm, "{export}");
        assert_eq!(result.parameter, None, "{export}");
    }
}

#[cfg(test)]
#[test]
fn dotnet_10_exports_are_accounted_for() {
    // The algorithm depends on an argument, context, provider or certificate.
    const OPEN: &[&str] = &[
        "EvpCipherCreate2",
        "EvpCipherCreatePartial",
        "EvpCipherFinalEx",
        "EvpCipherReset",
        "EvpCipherSetKeyAndIV",
        "EvpCipherUpdate",
        "EvpDigestCurrent",
        "EvpDigestCurrentXOF",
        "EvpDigestFinalEx",
        "EvpDigestFinalXOF",
        "EvpDigestOneShot",
        "EvpDigestReset",
        "EvpDigestSqueeze",
        "EvpDigestUpdate",
        "EvpDigestXOFOneShot",
        "EvpKdfFetch",
        "EvpKemAvailable",
        "EvpKemDecapsulate",
        "EvpKemEncapsulate",
        "EvpKemExportDecapsulationKey",
        "EvpKemExportEncapsulationKey",
        "EvpKemExportPrivateSeed",
        "EvpKemGeneratePkey",
        "EvpKemGetPalId",
        "EvpMacCurrent",
        "EvpMacFetch",
        "EvpMacFinal",
        "EvpMacInit",
        "EvpMacOneShot",
        "EvpMacReset",
        "EvpMacUpdate",
        "EvpMdCtxCreate",
        "EvpPKeySignPreEncoded",
        "EvpPKeySignPure",
        "EvpPKeyVerifyPreEncoded",
        "EvpPKeyVerifyPure",
        "GetRandomBytes",
        "LoadKeyFromProvider",
        "LoadPrivateKeyFromEngine",
        "LoadPublicKeyFromEngine",
        "X509ChainGetCachedOcspStatus",
        "X509ChainHasStapledOcsp",
        "X509ChainVerifyOcsp",
        "X509DecodeOcspToExpiration",
        "X509VerifyCert",
    ];
    let exports: BTreeSet<_> = include_str!("dotnet-10.0.1-exports.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(exports.len(), 384);
    let open: BTreeSet<_> = exports
        .iter()
        .copied()
        .filter(|name| unresolved_shim(name, shim(name).is_some()))
        .collect();
    assert_eq!(open, OPEN.iter().copied().collect());
    assert!(!support_shim("X509FutureExport"));
}

#[cfg(test)]
#[test]
fn frozen_cng_names_include_the_windows_aliases() {
    use super::names::windows;
    for name in [
        "3DES_112", "DESX", "ECDH", "ECDSA", "MD2", "MD4", "ML-DSA", "ML-KEM", "RSA_SIGN",
    ] {
        let bytes: Vec<_> = (name.len() as u32)
            .to_le_bytes()
            .into_iter()
            .chain(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes))
            .collect();
        let candidates = cng_candidates(&Budget::of(1024), &bytes).unwrap();
        assert_eq!(candidates, BTreeSet::from([name]));
        let expected = windows(name).first().unwrap().0;
        assert!(
            candidates
                .into_iter()
                .flat_map(windows)
                .any(|(algorithm, _)| algorithm == expected),
            "{name}"
        );
    }
}

fn heap(
    file: &File,
    loaded: &[Range<usize>],
    found: &mut BTreeSet<(Algorithm, String)>,
) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for range in loaded {
        let bytes = &file.bytes[range.clone()];
        file.budget.spend_aot(bytes.len()).ok_or(SPENT)?;
        for hit in JAVA.find_iter(bytes) {
            file.budget.spend_aot(64).ok_or(SPENT)?;
            // The name lives in a compact Java string's byte array.
            let Some(at) = hit.start().checked_sub(4) else {
                continue;
            };
            let len = u32::from_le_bytes(bytes[at..hit.start()].try_into().expect("length"));
            if !(hit.len() as u32 + 1..=96).contains(&len) {
                continue;
            }
            let Some(name) = bytes
                .get(hit.start()..)
                .and_then(|rest| rest.get(..len as usize))
                .and_then(|name| std::str::from_utf8(name).ok())
            else {
                continue;
            };
            if !seen.contains(name) {
                if let Some(algorithm) = provider(hit.pattern().as_usize(), &name[hit.len()..]) {
                    let name = super::super::name(name);
                    seen.insert(name.clone());
                    found.insert((algorithm, name));
                }
            }
        }
    }
    Ok(())
}

fn provider(package: usize, class: &str) -> Option<Algorithm> {
    if package == 0 {
        return match class {
            "MD2" | "MD4" | "MD5" | "SHA" => hash(class),
            "SHA2$SHA224" | "SHA2$SHA256" | "SHA5$SHA384" | "SHA5$SHA512" | "SHA5$SHA512_224"
            | "SHA5$SHA512_256" => hash(class.split_once('$')?.1),
            "SHA3$SHA224" => named("SHA3-224"),
            "SHA3$SHA256" => named("SHA3-256"),
            "SHA3$SHA384" => named("SHA3-384"),
            "SHA3$SHA512" => named("SHA3-512"),
            "SHA3$SHAKE128Hash" => named("SHAKE128"),
            "SHA3$SHAKE256Hash" => named("SHAKE256"),
            _ => None,
        };
    }
    match class {
        "AESCrypt" => named("AES"),
        "GaloisCounterMode$AESGCM" => named("AES-GCM"),
        "DESCrypt" => named("DES"),
        "DESedeCrypt" => named("3DES"),
        "ChaCha20Cipher$ChaCha20Only" => named("ChaCha20"),
        "ChaCha20Cipher$ChaCha20Poly1305" => named("ChaCha20-Poly1305"),
        "HmacMD5" => hmac("MD5"),
        "HmacSHA1" => hmac("SHA1"),
        _ => {
            if let Some(digest) = class.strip_prefix("HmacCore$Hmac") {
                return match digest {
                    "SHA224" | "SHA256" | "SHA384" | "SHA512" | "SHA512_224" | "SHA512_256"
                    | "SHA3_224" | "SHA3_256" | "SHA3_384" | "SHA3_512" => hmac(digest),
                    _ => None,
                };
            }
            let class = class
                .strip_prefix("AESCipher$")?
                .strip_suffix("_NoPadding")?;
            let (size, mode) = class.split_once('_')?;
            if !matches!(size, "AES128" | "AES192" | "AES256")
                || !matches!(mode, "CBC" | "CFB" | "ECB" | "OFB")
            {
                return None;
            }
            spelled(class).first().map(|one| one.0)
        }
    }
}

#[derive(Default)]
pub(super) struct Sbom {
    start: Option<u64>,
    length: Option<u64>,
}

impl Sbom {
    pub(super) fn symbol(&mut self, name: &str, address: u64) {
        match name {
            "sbom" => self.start = Some(address),
            "sbom_length" => self.length = Some(address),
            _ => {}
        }
    }

    fn read(
        &self,
        into: &mut Cryptography,
        file: &File,
        object: &object::File,
        embedded: &[Range<usize>],
    ) -> Look {
        const UNREAD: &str = "has a GraalVM SBOM that could not be read";
        const MAX_COMPRESSED: usize = 4 << 20;
        let section = section(object, file, embedded, |name| {
            matches!(name, ".sbom" | "sbom")
        })?;
        if section.is_none() && self.start.is_none() && self.length.is_none() {
            return Ok(());
        }
        let data = match (section, self.start, self.length) {
            (Some(bytes), _, _) => Some(bytes),
            (None, Some(start), Some(length)) => {
                let spend = |count| file.budget.spend_aot(count);
                let size = data_at(object, length, 8, embedded, spend)?
                    .and_then(|bytes| bytes.first_chunk().copied())
                    .map(u64::from_le_bytes)
                    .and_then(|size| usize::try_from(size).ok())
                    .filter(|size| *size <= MAX_COMPRESSED)
                    .ok_or(UNREAD)?;
                data_at(object, start, size, embedded, spend)?
            }
            _ => None,
        };
        let bytes = data
            .filter(|bytes| bytes.len() <= MAX_COMPRESSED)
            .ok_or(UNREAD)?;
        file.budget.spend_aot(bytes.len()).ok_or(SPENT)?;
        let mut gzip = GzDecoder::new(bytes);
        let mut json = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            let count = gzip.read(&mut chunk).map_err(|_| UNREAD)?;
            if count == 0 {
                break;
            }
            file.budget.spend_aot(count).ok_or(SPENT)?;
            if json.len() + count > 4 << 20 {
                return Err(UNREAD.into());
            }
            json.extend_from_slice(&chunk[..count]);
        }
        if sbom_has_crypto(&json, file.budget)? {
            into.missed(file.path, "names a cryptography package in its GraalVM SBOM, whose algorithms are not told by the SBOM");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Bill {
    #[serde(rename = "bomFormat")]
    format: String,
    #[serde(default)]
    components: Vec<Component>,
    metadata: Option<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    component: Option<Component>,
}

#[derive(Deserialize)]
struct Component {
    group: Option<String>,
    purl: Option<String>,
    #[serde(default)]
    components: Vec<Component>,
}

impl Component {
    fn has_crypto(&self, budget: &Budget) -> Result<bool, &'static str> {
        let group = self.group.as_deref();
        let purl = self
            .purl
            .as_deref()
            .and_then(|purl| purl.strip_prefix("pkg:maven/"))
            .and_then(|path| path.split_once('/'))
            .filter(|(_, name)| !name.is_empty());
        for group in group.into_iter().chain(purl.map(|(group, _)| group)) {
            budget.spend_aot(group.len()).ok_or(SPENT)?;
            if group == "org.openjsse"
                || crate::crypto::java::LIBRARIES.iter().any(|known| {
                    group.len() + 1 == known.len()
                        && group
                            .bytes()
                            .zip(known.bytes())
                            .all(|(a, b)| a == b || a == b'.' && b == b'/')
                })
            {
                return Ok(true);
            }
        }
        contains_crypto(&self.components, budget)
    }
}

fn contains_crypto(components: &[Component], budget: &Budget) -> Result<bool, &'static str> {
    for component in components {
        budget.spend_aot(16).ok_or(SPENT)?;
        if component.has_crypto(budget)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn sbom_has_crypto(json: &[u8], budget: &Budget) -> Result<bool, &'static str> {
    const UNREAD: &str = "has a GraalVM SBOM that could not be read";
    budget.spend_aot(json.len()).ok_or(SPENT)?;
    let bom: Bill = serde_json::from_slice(json).map_err(|_| UNREAD)?;
    if bom.format != "CycloneDX" {
        return Err(UNREAD);
    }
    if contains_crypto(&bom.components, budget)? {
        return Ok(true);
    }
    let main = bom.metadata.and_then(|metadata| metadata.component);
    contains_crypto(main.as_slice(), budget)
}

#[cfg(test)]
#[test]
fn a_graalvm_sbom_can_name_a_nested_maven_package_by_purl() {
    for components in [
        r#"[{"purl":"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"}]"#,
        r#"[{"name":"app","components":[{"purl":"pkg:maven/org.conscrypt/conscrypt-openjdk@2.5.2"}]}]"#,
    ] {
        let bom = format!(r#"{{"bomFormat":"CycloneDX","components":{components}}}"#);
        assert!(sbom_has_crypto(bom.as_bytes(), &crate::Budget::of(4096)).unwrap());
    }
    let other = br#"{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/org.bouncycastle/not-maven"}]}"#;
    assert!(!sbom_has_crypto(other, &crate::Budget::of(4096)).unwrap());
}

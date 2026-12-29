//! Presentation format of DNS master files (RFC 1035, section 5).

use super::{dkim, ech, found, missed, Cryptography, File, Lexer, Syntax, SPENT};
use crate::crypto::{
    algorithms::{named, size, tls},
    material, settings,
};
use std::net::{Ipv4Addr, Ipv6Addr};

const BAD: &str = "has a malformed DNS master file record";
const LARGE: &str = "has a DNS master file record that is too large to read";
const GENERIC: &str = "has generic DNS record data that is not read";
const BROKEN: &str = "has DNS records beside a line that is not one";
const OTHER: &str = "has a DNS record type that is not read";
const MAX_ROW: usize = 128 << 10;
const MAX_WORDS: usize = 256;

pub(super) fn read(into: &mut Cryptography, file: &File, text: &str) -> Option<bool> {
    let mut qualified = false;
    let mut anchored = false;
    let mut report = false;
    let mut whole = true;
    let mut doubt = false;
    let mut first = None;
    let stopped = rows(file, text, |line, row| {
        match row {
            Row::Anchor => {
                qualified = true;
                anchored = true;
            }
            Row::Plain(header) => qualified |= header,
            Row::Text(kind, data, header) => {
                let key = word!(kind, b"TXT") && dkim::marked(data);
                qualified |= header || key;
                report |= key || text_has_cryptography(data);
            }
            Row::Crypto(..) | Row::Gap(..) => {
                first.get_or_insert(line);
                qualified = true;
                report = true;
            }
            Row::Bad if !anchored => {
                doubt = true;
                return false;
            }
            Row::Unknown | Row::Large | Row::Bad => {
                doubt |= !qualified;
                report = true;
                whole = false;
            }
        }
        true
    });
    if doubt && !anchored {
        // Notes can have a record in them as an example.
        missed(into, file, first?, BROKEN);
        return Some(false);
    }
    if stopped != Ok(true) || !qualified {
        return None;
    }
    if !report {
        return Some(true);
    }
    if rows(file, text, |line, row| {
        if file.budget.spend(16 + file.path.len().min(1024)).is_none() {
            into.missed(file.path, SPENT);
            return false;
        }
        match row {
            Row::Crypto(kind, action) => action.report(into, file, line, kind),
            Row::Text(kind, data, _) => {
                if !(word!(kind, b"TXT") && dkim::read(into, file, line, data))
                    && text_has_cryptography(data)
                {
                    missed(into, file, line, settings::UNREAD_TEXT);
                }
            }
            Row::Gap(reason) => missed(into, file, line, reason),
            Row::Large => missed(into, file, line, LARGE),
            Row::Bad => missed(into, file, line, BAD),
            Row::Unknown => missed(into, file, line, OTHER),
            Row::Plain(_) | Row::Anchor => {}
        }
        true
    })
    .is_err()
    {
        into.missed(file.path, SPENT);
    }
    Some(whole)
}

fn text_has_cryptography(data: &[&str]) -> bool {
    data.iter()
        .any(|part| settings::word(part.as_bytes()).is_some())
}

enum Row<'a> {
    Anchor,
    Plain(bool),
    Text(&'a str, &'a [&'a str], bool),
    Crypto(&'a str, Action<'a>),
    Gap(&'static str),
    Unknown,
    Bad,
    Large,
}

fn rows(file: &File, text: &str, mut row: impl FnMut(u32, Row<'_>) -> bool) -> Result<bool, ()> {
    let mut lexer = Lexer::new(text, Syntax::Zone);
    let mut words = Vec::new();
    let (mut start, mut owner, mut grouped, mut large) = (None, false, false, false);
    loop {
        let token = match lexer.next() {
            Ok(token) => token,
            Err(line) => {
                if let Some((_, offset, _)) = start {
                    file.budget.spend(1 + lexer.at - offset).ok_or(())?;
                }
                return Ok(row(line, Row::Bad));
            }
        };
        let done = token.is_none();
        let end = done || token.is_some_and(|token| token.text == "\n" && !grouped);
        if end {
            if let Some((line, offset, indented)) = start.take() {
                file.budget.spend(1 + lexer.at - offset).ok_or(())?;
                let value = match parse(&words, indented, &mut owner) {
                    Row::Bad if large && owner => Row::Large,
                    other if !matches!(other, Row::Bad) && large => Row::Large,
                    other => other,
                };
                let value = if grouped { Row::Bad } else { value };
                if !row(line, value) {
                    return Ok(false);
                }
            }
            if done {
                break;
            }
            words.clear();
            large = false;
        } else if let Some(token) = token.filter(|token| token.text != "\n") {
            let (_, offset, _) =
                *start.get_or_insert((token.line, lexer.at - token.text.len(), token.indented));
            match token.text {
                "(" if !grouped => grouped = true,
                ")" if grouped => grouped = false,
                "(" | ")" => {
                    if !row(token.line, Row::Bad) {
                        return Ok(false);
                    }
                    while lexer
                        .next()
                        .is_ok_and(|next| next.is_some_and(|token| token.text != "\n"))
                    {
                    }
                    file.budget.spend(1 + lexer.at - offset).ok_or(())?;
                    start = None;
                    words.clear();
                    grouped = false;
                    large = false;
                }
                _ if lexer.at - offset > MAX_ROW || words.len() == MAX_WORDS => large = true,
                _ if !large => words.push(token.text),
                _ => {}
            }
        }
    }
    Ok(true)
}

fn parse<'a>(words: &'a [&'a str], indented: bool, owner: &mut bool) -> Row<'a> {
    let Some((&first, rest)) = words.split_first() else {
        return Row::Bad;
    };
    if first.starts_with('$') {
        return match rest {
            [origin] if word!(first, b"$ORIGIN") && domain(origin) => Row::Anchor,
            [value] if word!(first, b"$TTL") && ttl(value) => Row::Plain(true),
            [_] | [_, _] if word!(first, b"$INCLUDE") => {
                Row::Gap("has an included DNS master file that is not read here")
            }
            [_, _, _, ..] if word!(first, b"$GENERATE") => {
                Row::Gap("has generated DNS records that are not read")
            }
            _ => Row::Bad,
        };
    }
    let mut fields = if indented {
        if !*owner {
            return Row::Bad;
        }
        words
    } else {
        if !domain(first) {
            return Row::Bad;
        }
        *owner = true;
        rest
    };
    let (mut has_ttl, mut has_class) = (false, false);
    while let Some((&field, rest)) = fields.split_first() {
        if !has_ttl && ttl(field) {
            has_ttl = true;
        } else if !has_class
            && (word!(field, b"IN", b"CH", b"HS", b"CS")
                || numeric(field, const { &crate::turned(b"CLASS") }).is_some())
        {
            has_class = true;
        } else {
            break;
        }
        fields = rest;
    }
    let Some((&kind, data)) = fields.split_first().filter(|(_, data)| !data.is_empty()) else {
        return Row::Bad;
    };
    let header = has_class || has_ttl;
    if data.first() == Some(&r"\#") || numeric(kind, const { &crate::turned(b"TYPE") }).is_some() {
        return match data {
            [r"\#", length, body @ ..]
                if number::<u16>(length).is_some_and(|len| {
                    hex_len(body).or_else(|| body.is_empty().then_some(0)) == Some(usize::from(len))
                }) =>
            {
                Row::Gap(GENERIC)
            }
            _ => Row::Bad,
        };
    }
    let action = if word!(kind, b"DNSKEY", b"CDNSKEY", b"KEY") {
        key(kind, data)
    } else if word!(kind, b"KEYDATA") {
        match data {
            [refresh, add, remove, key_data @ ..]
                if [refresh, add, remove].iter().all(|time| time_field(time)) =>
            {
                key(kind, key_data)
            }
            _ => None,
        }
    } else if word!(kind, b"DS", b"CDS") {
        ds(kind, data)
    } else if word!(kind, b"RRSIG", b"SIG") {
        signature(data)
    } else if word!(kind, b"NSEC3", b"NSEC3PARAM") {
        nsec3(kind, data)
    } else if word!(kind, b"TLSA") {
        tlsa(data)
    } else if word!(kind, b"SSHFP") {
        sshfp(data)
    } else if word!(kind, b"SVCB", b"HTTPS") && ordinary(kind, data) {
        let parameters = &data[2..];
        if parameters.iter().any(|value| ech::malformed(value)) {
            return Row::Gap(BAD);
        }
        let has_ech = parameters
            .iter()
            .any(|value| ech::parameter(value).is_some());
        let issue = ech::parameter_issue(parameters, has_ech);
        if has_ech || issue.is_some() {
            Some(Action::Ech(parameters, issue))
        } else {
            return Row::Plain(true);
        }
    } else if word!(
        kind,
        b"CERT",
        b"DLV",
        b"TA",
        b"IPSECKEY",
        b"OPENPGPKEY",
        b"HIP",
        b"SMIMEA",
        b"TKEY",
        b"TSIG",
        b"ZONEMD",
        b"RKEY",
        b"DHCID",
        b"NULL",
        b"SINK",
        b"UNSPEC",
        b"DOA",
        b"WALLET"
    ) {
        // Some of these are words of prose too, which no number follows.
        let prose = !(has_class && has_ttl)
            && word!(kind, b"CERT", b"TA", b"HIP", b"NULL", b"SINK", b"WALLET")
            && !data
                .iter()
                .take(2)
                .any(|word| word.starts_with(|c: char| c.is_ascii_digit()));
        return if header && !prose {
            Row::Gap(OTHER)
        } else {
            Row::Unknown
        };
    } else {
        if ordinary(kind, data) {
            return if word!(kind, b"SOA") {
                Row::Anchor
            } else if word!(kind, b"CAA") {
                Row::Text(kind, &data[2..], true)
            } else if word!(kind, b"NAPTR") {
                Row::Text(kind, &data[2..5], true)
            } else {
                Row::Plain(true)
            };
        }
        if word!(kind, b"A", b"AAAA", b"NS", b"PTR", b"CNAME", b"SOA", b"MX", b"SRV") {
            return Row::Bad;
        }
        if text_record(kind, data) {
            return Row::Text(kind, data, header);
        }
        return if rrtype(kind) {
            // Other lists have a name, a number and a name too, such as the
            // libraries of a Debian package, and prose has "in" after a word.
            if has_class && has_ttl {
                Row::Gap(OTHER)
            } else {
                Row::Unknown
            }
        } else {
            Row::Bad
        };
    };
    match action {
        Some(Action::Delete) => Row::Plain(true),
        Some(action) => Row::Crypto(kind, action),
        None if word!(kind, b"KEY", b"SIG")
            && !has_ttl
            && data.len() < 8
            && number::<u16>(data[0]).is_none() =>
        {
            Row::Unknown
        }
        None if has_class || indented || number::<u16>(data[0]).is_some() => Row::Gap(BAD),
        None => Row::Bad,
    }
}

fn numeric<const N: usize>(text: &str, prefix: &'static [u8; N]) -> Option<u16> {
    if !text
        .as_bytes()
        .get(..N)?
        .eq_ignore_ascii_case(&crate::mark(prefix))
    {
        return None;
    }
    number(text.get(N..)?)
}

pub(super) fn number<T: std::str::FromStr>(value: &str) -> Option<T> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

macro_rules! mnemonic {
    ($text:expr, $($code:literal => [$($label:literal),+]),+ $(,)?) => {
        number($text).or_else(|| {
            $(if word!($text, $($label),+) { return Some($code); })+
            None
        })
    };
}

fn signature_code(text: &str) -> Option<u8> {
    mnemonic!(text,
        0 => [b"DELETE"], 1 => [b"RSAMD5"], 2 => [b"DH"], 3 => [b"DSA"],
        5 => [b"RSASHA1"], 6 => [b"DSA-NSEC3-SHA1", b"NSEC3DSA"],
        7 => [b"RSASHA1-NSEC3-SHA1", b"NSEC3RSASHA1"],
        8 => [b"RSASHA256"], 10 => [b"RSASHA512"], 12 => [b"ECC-GOST", b"ECCGOST"],
        13 => [b"ECDSAP256SHA256", b"ECDSA256"],
        14 => [b"ECDSAP384SHA384", b"ECDSA384"],
        15 => [b"ED25519"], 16 => [b"ED448"], 17 => [b"SM2SM3"],
        18 => [b"MLDSA44"], 19 => [b"MTLMLDSA44"], 23 => [b"ECC-GOST12"],
        252 => [b"INDIRECT"], 253 => [b"PRIVATEDNS"], 254 => [b"PRIVATEOID"],
    )
}

fn digest_code(text: &str) -> Option<u8> {
    mnemonic!(text,
        1 => [b"SHA-1", b"SHA1"], 2 => [b"SHA-256", b"SHA256"],
        3 => [b"GOST", b"GOST94", b"GOST-R-34.11-94", b"GOST R 34.11-94"],
        4 => [b"SHA-384", b"SHA384"],
        5 => [b"GOST2012", b"GOST-R-34.11-2012", b"GOST R 34.11-2012"],
        6 => [b"SM3"],
    )
}

fn ttl(mut value: &str) -> bool {
    let mut total = 0u32;
    while let Some(end) = value.bytes().position(|byte| !byte.is_ascii_digit()) {
        let Some(n) = number::<u32>(&value[..end]) else {
            return false;
        };
        let unit = match value.as_bytes()[end].to_ascii_lowercase() {
            b'w' => 604800,
            b'd' => 86400,
            b'h' => 3600,
            b'm' => 60,
            b's' => 1,
            _ => return false,
        };
        let Some(sum) = n.checked_mul(unit).and_then(|n| total.checked_add(n)) else {
            return false;
        };
        total = sum;
        value = &value[end + 1..];
        if value.is_empty() {
            return true;
        }
    }
    number::<u32>(value)
        .and_then(|n| total.checked_add(n))
        .is_some()
}

fn domain(value: &str) -> bool {
    if matches!(value, "." | "@") {
        return true;
    }
    let mut bytes = value.bytes();
    let mut label = 0;
    let mut length = 1;
    while let Some(byte) = bytes.next() {
        match byte {
            b'.' if label > 0 => {
                if bytes.len() == 0 {
                    return true;
                }
                length += label + 1;
                label = 0;
                continue;
            }
            b'\\' => match bytes.next() {
                Some(first) if first.is_ascii_digit() => {
                    let (Some(second), Some(third)) = (bytes.next(), bytes.next()) else {
                        return false;
                    };
                    if !second.is_ascii_digit()
                        || !third.is_ascii_digit()
                        || u16::from(first - b'0') * 100
                            + u16::from(second - b'0') * 10
                            + u16::from(third - b'0')
                            > 255
                    {
                        return false;
                    }
                }
                Some(_) => {}
                None => return false,
            },
            b'!'..=0xff if !matches!(byte, b'.' | b'"' | b'(' | b')' | b';' | 0x7f) => {}
            _ => return false,
        }
        label += 1;
        if label > 63 || length + label >= 255 {
            return false;
        }
    }
    label != 0
}

fn rrtype(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 16
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn ordinary(kind: &str, data: &[&str]) -> bool {
    match data {
        [address] if word!(kind, b"A") => address.parse::<Ipv4Addr>().is_ok(),
        [address] if word!(kind, b"AAAA") => address.parse::<Ipv6Addr>().is_ok(),
        [host]
            if word!(
                kind, b"NS", b"PTR", b"CNAME", b"DNAME", b"MB", b"MG", b"MR", b"MD", b"MF"
            ) =>
        {
            domain(host)
        }
        [first, second, serial, times @ ..] if word!(kind, b"SOA") => {
            domain(first)
                && domain(second)
                && number::<u32>(serial).is_some()
                && times.len() == 4
                && times.iter().all(|time| ttl(time))
        }
        [priority, host] if word!(kind, b"MX", b"AFSDB", b"RT", b"KX", b"LP") => {
            number::<u16>(priority).is_some() && domain(host)
        }
        [priority, weight, port, host] if word!(kind, b"SRV") => {
            [priority, weight, port]
                .iter()
                .all(|n| number::<u16>(n).is_some())
                && domain(host)
        }
        [next, types @ ..] if word!(kind, b"NSEC", b"NXT") => {
            domain(next) && types.iter().all(|kind| rrtype(kind))
        }
        [priority, host, ..] if word!(kind, b"SVCB", b"HTTPS") => {
            number::<u16>(priority).is_some() && domain(host)
        }
        [flags, tag, _] if word!(kind, b"CAA") => number::<u8>(flags).is_some() && !tag.is_empty(),
        [order, preference, _, _, _, host] if word!(kind, b"NAPTR") => {
            number::<u16>(order).is_some() && number::<u16>(preference).is_some() && domain(host)
        }
        _ => false,
    }
}

fn text_record(kind: &str, data: &[&str]) -> bool {
    word!(
        kind,
        b"TXT",
        b"SPF",
        b"LOC",
        b"URI",
        b"EUI48",
        b"EUI64",
        b"APL",
        b"WKS",
        b"X25",
        b"ISDN",
        b"NSAP",
        b"GPOS",
        b"PX",
        b"A6",
        b"NID",
        b"L32",
        b"L64",
        b"AMTRELAY",
        b"CSYNC",
        b"AVC",
        b"TALINK",
        b"NINFO",
        b"UID",
        b"GID",
        b"UINFO",
        b"CLA",
        b"IPN"
    ) || data.len() == 2 && word!(kind, b"HINFO", b"RP", b"MINFO")
}

fn hex_len(words: &[&str]) -> Option<usize> {
    let digits: usize = words.iter().map(|word| word.len()).sum();
    (digits != 0
        && digits.is_multiple_of(2)
        && words
            .iter()
            .flat_map(|word| word.bytes())
            .all(|byte| byte.is_ascii_hexdigit()))
    .then_some(digits / 2)
}

pub(super) fn base64_words(words: &[&str]) -> bool {
    base64_digits(words.iter().flat_map(|word| word.bytes()))
}

pub(super) fn base64_digits(bytes: impl Iterator<Item = u8>) -> bool {
    base64_len(bytes, false).is_some()
}

pub(super) fn strict_base64_len(bytes: impl Iterator<Item = u8>) -> Option<usize> {
    base64_len(bytes, true)
}

fn base64_len(bytes: impl Iterator<Item = u8>, strict: bool) -> Option<usize> {
    let (mut digits, mut pad, mut last) = (0usize, 0, 0);
    for byte in bytes {
        match byte {
            b'=' => pad += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if pad == 0 => {
                digits += 1;
                last = byte;
            }
            _ => return None,
        }
    }
    let valid = match (digits % 4, pad) {
        (0, 0) => true,
        (2 | 3, 0) => !strict,
        (2, 2) => !strict || b"AQgw".contains(&last),
        (3, 1) => !strict || b"AEIMQUYcgkosw048".contains(&last),
        _ => false,
    };
    (digits > 0 && valid).then_some(digits * 3 / 4)
}

enum Action<'a> {
    Key(u8, &'a [&'a str], Option<usize>),
    Ds(u8, u8, usize),
    Sig(u8, Option<usize>),
    Nsec(u8, bool),
    Tlsa(u8, u8, u8, usize),
    Sshfp(u8, u8, usize),
    Ech(&'a [&'a str], Option<&'static str>),
    Delete,
}

fn key<'a>(kind: &str, data: &'a [&'a str]) -> Option<Action<'a>> {
    let [flags, protocol, algorithm, body @ ..] = data else {
        return None;
    };
    let flags = number::<u16>(flags)?;
    let algorithm = signature_code(algorithm)?;
    let protocol = number::<u8>(protocol)?;
    let legacy = word!(kind, b"KEY");
    if protocol != 3 && !legacy {
        return None;
    }
    if legacy && flags & 0xc000 == 0xc000 && body.is_empty() {
        return (algorithm == 0).then_some(Action::Delete);
    }
    if flags == 0 && algorithm == 0 && body == ["AA=="] && word!(kind, b"CDNSKEY") {
        return Some(Action::Delete);
    }
    let length = strict_base64_len(body.iter().flat_map(|word| word.bytes()));
    Some(Action::Key(algorithm, body, length))
}

fn ds<'a>(kind: &str, data: &[&str]) -> Option<Action<'a>> {
    let [tag, algorithm, digest, body @ ..] = data else {
        return None;
    };
    let (tag, algorithm, digest) = (
        number::<u16>(tag)?,
        signature_code(algorithm)?,
        digest_code(digest)?,
    );
    if (tag, algorithm, digest) == (0, 0, 0) && matches!(body, ["0" | "00"]) && word!(kind, b"CDS")
    {
        return Some(Action::Delete);
    }
    Some(Action::Ds(algorithm, digest, hex_len(body)?))
}

fn signature<'a>(data: &[&str]) -> Option<Action<'a>> {
    let [covered, algorithm, labels, original, end, start, tag, signer, sig @ ..] = data else {
        return None;
    };
    let algorithm = signature_code(algorithm)?;
    (rrtype(covered)
        && number::<u8>(labels).is_some()
        && ttl(original)
        && time_field(end)
        && time_field(start)
        && number::<u16>(tag).is_some()
        && domain(signer))
    .then_some(())?;
    Some(Action::Sig(
        algorithm,
        strict_base64_len(sig.iter().flat_map(|word| word.bytes())),
    ))
}

fn time_field(value: &str) -> bool {
    number::<u32>(value).is_some() || value.len() == 14 && number::<u64>(value).is_some()
}

fn nsec3<'a>(kind: &str, data: &[&str]) -> Option<Action<'a>> {
    let [algorithm, flags, iterations, salt, rest @ ..] = data else {
        return None;
    };
    let algorithm = number(algorithm)?;
    number::<u8>(flags)?;
    number::<u16>(iterations)?;
    let next = match rest {
        [] => word!(kind, b"NSEC3PARAM"),
        [next, types @ ..] => {
            word!(kind, b"NSEC3")
                && next
                    .bytes()
                    .all(|byte| matches!(byte.to_ascii_uppercase(), b'0'..=b'9' | b'A'..=b'V'))
                && types.iter().all(|kind| rrtype(kind))
        }
    };
    let valid_length = algorithm != 1 || rest.first().is_none_or(|hash| hash.len() == 32);
    (next && (*salt == "-" || hex_len(&[*salt]).is_some()))
        .then_some(Action::Nsec(algorithm, valid_length))
}

fn tlsa<'a>(data: &[&str]) -> Option<Action<'a>> {
    let [usage, selector, matching, body @ ..] = data else {
        return None;
    };
    Some(Action::Tlsa(
        number(usage)?,
        number(selector)?,
        number(matching)?,
        hex_len(body)?,
    ))
}

fn sshfp<'a>(data: &[&str]) -> Option<Action<'a>> {
    let [algorithm, digest, body @ ..] = data else {
        return None;
    };
    Some(Action::Sshfp(
        number(algorithm)?,
        number(digest)?,
        hex_len(body)?,
    ))
}

fn rsa_bits(words: &[&str]) -> Option<i32> {
    let text = words.concat();
    let bytes = material::base64(text.as_bytes())?;
    let (&first, rest) = bytes.split_first()?;
    let (exponent, rest) = if first == 0 {
        let (length, rest) = rest.split_first_chunk::<2>()?;
        (usize::from(u16::from_be_bytes(*length)), rest)
    } else {
        (usize::from(first), rest)
    };
    if exponent == 0 || rest.get(..exponent)?.first() == Some(&0) {
        return None;
    }
    material::bit_length(rest.get(exponent..)?)
}

pub(super) fn trust_anchor(
    into: &mut Cryptography,
    file: &File,
    line: u32,
    digest: bool,
    fields: [&str; 4],
) {
    let [first, second, third, value] = fields;
    let kind = if digest { "DS" } else { "DNSKEY" };
    if value.len() <= MAX_ROW {
        let value = value
            .strip_prefix('"')
            .and_then(|body| body.strip_suffix('"'))
            .unwrap_or(value);
        let mut data = vec![first, second, third];
        data.extend(value.split_ascii_whitespace().take(MAX_WORDS - 2));
        if data.len() <= MAX_WORDS {
            let action = if digest {
                ds(kind, &data)
            } else {
                key(kind, &data)
            };
            if let Some(action) = action {
                action.report(into, file, line, kind);
                return;
            }
        }
    }
    missed(into, file, line, "has a BIND trust anchor that is not read");
}

impl Action<'_> {
    fn report(self, into: &mut Cryptography, file: &File, line: u32, kind: &str) {
        let label = kind.to_ascii_uppercase();
        let mut report = |field: &str, code, names: &[&str]| {
            if names.is_empty() {
                missed(
                    into,
                    file,
                    line,
                    format!("has an unknown {label} {field} ({code})"),
                );
            } else {
                for name in names {
                    if let Some(algorithm) = super::algorithm(name) {
                        found(into, file, line, &label, algorithm);
                    }
                }
            }
        };
        match self {
            Self::Key(code, _, None) | Self::Sig(code, None) => {
                report("algorithm number", code, signature_names(code));
                missed(
                    into,
                    file,
                    line,
                    "has a DNS key or signature with invalid Base64",
                );
            }
            Self::Key(code, body, Some(_)) if rsa(code) => {
                let bits = rsa_bits(body);
                let minimum = if code == 10 { 1024 } else { 512 };
                if bits.is_none() {
                    missed(
                        into,
                        file,
                        line,
                        "has a DNS RSA key size that could not be read",
                    );
                } else if bits.is_some_and(|bits| !(minimum..=4096).contains(&bits)) {
                    missed(into, file, line, "has a DNS RSA key with an invalid size");
                }
                if let Some(algorithm) = named("RSASSA-PKCS1") {
                    let parameter = bits.and_then(size);
                    let place = match bits.filter(|_| parameter.is_none()) {
                        Some(bits) => format!("{label} ({bits}-bit RSA)"),
                        None => label.clone(),
                    };
                    found(into, file, line, &place, algorithm.with(parameter));
                }
                if let Some(digest) = signature_names(code).get(1).and_then(|name| named(name)) {
                    found(into, file, line, &label, digest);
                }
            }
            Self::Key(code, _, Some(length)) => {
                report("algorithm number", code, signature_names(code));
                let expected = match code {
                    12 | 13 | 17 | 23 => 64,
                    14 => 96,
                    15 => 32,
                    16 => 57,
                    18 | 19 => 1312,
                    _ => length,
                };
                if length != expected {
                    missed(into, file, line, "has a DNS key with an invalid length");
                }
            }
            Self::Sig(code, Some(length)) => {
                report("algorithm number", code, signature_names(code));
                let valid = match code {
                    1 | 5 | 7 | 8 => (64..=512).contains(&length),
                    10 => (128..=512).contains(&length),
                    3 | 6 => length == 41,
                    12 | 13 | 15 | 17 | 23 => length == 64,
                    14 => length == 96,
                    16 => length == 114,
                    18 => length == 2420,
                    _ => true,
                };
                if !valid {
                    missed(
                        into,
                        file,
                        line,
                        "has a DNS signature with an invalid length",
                    );
                }
            }
            Self::Ds(code, digest, length) => {
                report("algorithm number", code, signature_names(code));
                report(
                    "digest type",
                    digest,
                    match digest {
                        1 => &["SHA-1"],
                        2 => &["SHA-256"],
                        3 => &["GOST R 34.11-94"],
                        4 => &["SHA-384"],
                        5 => &["GOST R 34.11-2012-256"],
                        6 => &["SM3"],
                        _ => &[],
                    },
                );
                let expected = match digest {
                    1 => 20,
                    2 | 3 | 5 | 6 => 32,
                    4 => 48,
                    _ => length,
                };
                if length != expected {
                    missed(into, file, line, "has a DNS digest with an invalid length");
                }
            }
            Self::Nsec(code, valid_length) => {
                report(
                    "hash algorithm",
                    code,
                    if code == 1 { &["SHA-1"] } else { &[] },
                );
                if !valid_length {
                    missed(
                        into,
                        file,
                        line,
                        "has an NSEC3 next owner hash with an invalid length",
                    );
                }
            }
            Self::Tlsa(usage, selector, matching, length) => {
                if usage > 3 {
                    report("certificate usage", usage, &[]);
                }
                if selector > 2 {
                    report("selector", selector, &[]);
                }
                if matching != 0 {
                    report(
                        "matching type",
                        matching,
                        match matching {
                            1 => &["SHA-256"],
                            2 => &["SHA-512"],
                            _ => &[],
                        },
                    );
                } else {
                    missed(
                        into,
                        file,
                        line,
                        "has full TLSA association data whose key or certificate is not read",
                    );
                }
                if matching == 1 && length != 32 || matching == 2 && length != 64 {
                    missed(
                        into,
                        file,
                        line,
                        "has a TLSA association with an invalid length",
                    );
                }
                found(into, file, line, &label, tls());
            }
            Self::Sshfp(code, digest, length) => {
                report(
                    "key algorithm",
                    code,
                    match code {
                        1 => &["RSA"],
                        2 => &["DSA"],
                        3 => &["ECDSA"],
                        4 => &["Ed25519"],
                        6 => &["Ed448"],
                        7 => &["ML-DSA-44", "Ed25519"],
                        8 => &["ML-DSA-87", "ECDSA-P-384"],
                        _ => &[],
                    },
                );
                report(
                    "fingerprint type",
                    digest,
                    match digest {
                        1 => &["SHA-1"],
                        2 => &["SHA-256"],
                        _ => &[],
                    },
                );
                if digest == 1 && length != 20 || digest == 2 && length != 32 {
                    missed(
                        into,
                        file,
                        line,
                        "has an SSHFP fingerprint with an invalid length",
                    );
                }
            }
            Self::Ech(parameters, issue) => {
                if let Some(issue) = issue {
                    missed(into, file, line, issue);
                }
                ech::read(into, file, line, &label, parameters);
            }
            Self::Delete => {}
        }
    }
}

fn rsa(code: u8) -> bool {
    matches!(code, 1 | 5 | 7 | 8 | 10)
}

pub(super) fn signature_names(code: u8) -> &'static [&'static str] {
    match code {
        1 => &["RSASSA-PKCS1", "MD5"],
        2 => &["DH"],
        3 | 6 => &["DSA", "SHA-1"],
        5 | 7 => &["RSASSA-PKCS1", "SHA-1"],
        8 => &["RSASSA-PKCS1", "SHA-256"],
        10 => &["RSASSA-PKCS1", "SHA-512"],
        12 => &["GOST R 34.10-2001", "GOST R 34.11-94"],
        13 => &["ECDSA-P-256", "SHA-256"],
        14 => &["ECDSA-P-384", "SHA-384"],
        15 => &["Ed25519"],
        16 => &["Ed448"],
        17 => &["SM2", "SM3"],
        18 => &["ML-DSA-44"],
        19 => &["MTL-ML-DSA-44"],
        23 => &["GOST R 34.10-2012", "GOST R 34.11-2012-256"],
        _ => &[],
    }
}

//! What the address of a connection says of TLS. Many libraries use TLS by
//! themselves, and only `https://…` says that they do.

/// Reasons for what isn't read, the same in all languages.
pub(crate) const ADDRESS: &str =
    "connects to an address that is only known when it runs, maybe with TLS";
pub(super) const HANDED: &str =
    "gives an https address to something that isn't known, maybe to use TLS";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Address {
    Plain,
    Tls,
    /// It isn't known before the program runs.
    Open,
}

/// What an address says, as far as it is known. The marks stand for what isn't.
pub(super) fn of(text: &str, marks: &[char]) -> Address {
    let text = text.trim_start();
    if is_tls(text.as_bytes()) {
        return Address::Tls;
    }
    // Nothing before the first mark tells how it begins.
    let known = text.split(marks).next().unwrap_or(text);
    let is_cut = known.len() < text.len();
    match is_cut && !known.contains(':') && !known.starts_with('/') {
        true => Address::Open,
        false => Address::Plain,
    }
}

/// Whether a text begins as the address of a connection with TLS.
pub(super) fn is_tls(text: &[u8]) -> bool {
    let starts: [&[u8]; 5] = [b"https:", b"wss:", b"ftps:", b"ssl://", b"tls://"];
    starts.iter().any(|start| {
        text.get(..start.len())
            .is_some_and(|begin| begin.eq_ignore_ascii_case(start))
    })
}

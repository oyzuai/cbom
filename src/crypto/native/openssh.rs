//! Portable OpenSSH announces its own release separately from peer banners.

use crate::crypto::{
    algorithms::ssh, knowledge::key_exchange::Library, Cryptography, Evidence, File, Occurrence,
};
use crate::{contains, mark, turned, Budget, SPENT};
use aho_corasick::AhoCorasick;
use object::Object as _;

pub(super) fn read(into: &mut Cryptography, file: &File, object: &object::File<'_>) {
    let role = match file.name() {
        "ssh" | "ssh.exe" => "client",
        "sshd" | "sshd.exe" | "sshd-session" | "sshd-session.exe" => "server",
        _ => return,
    };
    if object.entry() == 0 {
        return;
    }
    let version = match version(file.bytes, file.budget) {
        Ok(Some(version)) => version,
        Ok(None) => return,
        Err(why) => {
            into.missed(file.path, why);
            return;
        }
    };
    into.found(
        ssh(),
        None,
        Occurrence {
            evidence: Evidence::Linked,
            location: file.path.to_owned(),
            line: None,
            symbol: "OpenSSH".to_owned(),
            caller: None,
            source: None,
        },
    );
    Library {
        name: "OpenSSH",
        version,
        version_from: file.path,
        version_source: "OpenSSH version text",
        provider: None,
        provider_candidates: &[],
        protocols: None,
        role: Some(role),
    }
    .record(into, ssh(), file.path, None);
}

fn version<'a>(bytes: &'a [u8], budget: &Budget) -> Result<Option<&'a str>, &'static str> {
    static MARK: [u8; 9] = turned(b"\0OpenSSH_");
    static GREETING: [u8; 19] = turned(b"\0SSH-%d.%d-%s%s%s\r\n");
    budget.spend(bytes.len()).ok_or(SPENT)?;
    if !contains(bytes, &mark(&GREETING)) {
        return Ok(None);
    }
    let search = AhoCorasick::new([mark(&MARK)]).expect("one fixed banner");
    let mut version = None;
    for found in search.find_iter(bytes) {
        budget.spend(32).ok_or(SPENT)?;
        let rest = &bytes[found.end()..];
        let end = rest
            .iter()
            .take(32)
            .position(|byte| matches!(byte, b' ' | 0));
        let text = end.and_then(|end| std::str::from_utf8(&rest[..end]).ok());
        if let Some(text) = text.filter(|text| portable_release(text)) {
            if version.replace(text).is_some_and(|old| old != text) {
                return Err("names more than one OpenSSH release");
            }
        }
    }
    Ok(version)
}

fn portable_release(text: &str) -> bool {
    let numbers = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    text.split_once('p').is_some_and(|(release, patch)| {
        numbers(patch)
            && release
                .split_once('.')
                .is_some_and(|(major, minor)| numbers(major) && numbers(minor))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::knowledge::key_exchange::row;

    #[test]
    fn a_release_banner_needs_the_protocol_identification_string() {
        let cases: &[(&[u8], Option<&str>)] = &[
            (b"\0OpenSSH_10.0p2\0", None),
            (
                b"\0SSH-%d.%d-%s%s%s\r\n\0OpenSSH_10.0p2\0OpenSSH_2.0\0",
                Some("10.0p2"),
            ),
        ];
        for &(bytes, expected) in cases {
            let budget = Budget::new(1 << 20);
            budget.begin(bytes.len());
            assert_eq!(version(bytes, &budget), Ok(expected));
        }
    }

    #[test]
    fn openssh_lists_the_kex_offered_by_each_verified_release() {
        let groups = |version| {
            row("OpenSSH", version).unwrap()["groups"]
                .as_array()
                .unwrap()
        };
        assert_eq!(groups("8.0p1").len(), 10);
        assert_eq!(groups("8.9p1")[5], "sntrup761x25519-sha512@openssh.com");
        assert_eq!(groups("9.0p1")[0], "sntrup761x25519-sha512@openssh.com");
        assert_eq!(groups("9.9p1")[2], "mlkem768x25519-sha256");
        assert_eq!(groups("10.0p2")[0], "mlkem768x25519-sha256");
        assert_eq!(
            row("OpenSSH", "10.0p2").unwrap()["server-groups"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
        assert!(row("OpenSSH", "9.8p2").is_none());
        assert!(row("OpenSSH", "10.6p3").is_none());
    }
}

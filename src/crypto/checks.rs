//! Whether a connection with TLS checks who is at the other end. One that doesn't
//! is still encrypted, but anyone in between can read along.

pub(super) mod body;

/// What the code or a setting shows. That nothing was seen doesn't say that the
/// check is on.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    Default,
    serde::Serialize,
    serde::Deserialize,
)]
pub(super) enum Checks {
    #[default]
    Unseen,
    On,
    /// The certificate has to be a good one, but can be that of anyone.
    HostnameOff,
    Off,
}

impl Checks {
    pub(super) fn word(self) -> Option<&'static str> {
        match self {
            Self::Unseen => None,
            Self::On => Some("on"),
            Self::HostnameOff => Some("hostname-off"),
            Self::Off => Some("off"),
        }
    }
}

/// Reasons for what isn't read, the same in all languages.
pub(super) const MAYBE: &str =
    "may turn the check of certificates off, which is only known when it runs";
/// In place of `address::ADDRESS`, where the check is off.
pub(super) const ADDRESS_UNCHECKED: &str =
    "connects to an address that is only known when it runs, maybe with TLS and then without a check of the certificate";

pub(super) fn by_presence(low: &str) -> Option<Checks> {
    (low == "gitsslnoverify").then_some(Checks::Off)
}

/// Settings that turn the check off, whatever reads them, and the values with
/// which they do. Names are in lower case and have only letters and digits.
pub(super) fn setting(low: &str, value: &str) -> Checks {
    if let Some(checks) = by_presence(low) {
        return checks;
    }
    let value = value.to_ascii_lowercase();
    let is_off = matches!(&*value, "0" | "false" | "no" | "off" | "none");
    let is_on = matches!(&*value, "1" | "true" | "yes" | "on");
    match low {
        // Node has only this one value for it.
        "nodetlsrejectunauthorized" if value == "0" => Checks::Off,
        _ if is_off && ON.contains(&low) || is_on && OFF.contains(&low) => Checks::Off,
        _ if is_off && HOSTNAME.contains(&low) => Checks::HostnameOff,
        _ => Checks::Unseen,
    }
}

/// Whether a setting is about the check, whatever its value.
pub(super) fn is_setting(low: &str) -> bool {
    low == "nodetlsrejectunauthorized"
        || by_presence(low).is_some()
        || [ON, OFF, HOSTNAME].iter().any(|all| all.contains(&low))
}

/// They have it checked.
const ON: &[&str] = &[
    "curloptsslverifypeer",
    "httpsslverify",
    "httpssslverify",
    "npmconfigstrictssl",
    "proxysslverify",
    "rejectunauthorized",
    "sslverify",
    "sslverifypeer",
    "strictssl",
    "tlsverify",
    "validatecerts",
    "verifyservercertificate",
    "verifyssl",
];

/// They have it left out.
const OFF: &[&str] = &[
    "insecureskiptlsverify",
    "insecureskiptlsverification",
    "insecureskipverify",
    "skiptlsverify",
    "sslnoverify",
    "tlsinsecureskipverify",
    "tlsskipverify",
    "trustservercertificate",
];

const HOSTNAME: &[&str] = &["checkhostname", "sslverifyhost", "verifyhostname"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_say_whether_it_is_off() {
        for (name, value, checks) in [
            ("nodetlsrejectunauthorized", "0", Checks::Off),
            ("nodetlsrejectunauthorized", "false", Checks::Unseen),
            ("nodetlsrejectunauthorized", "1", Checks::Unseen),
            ("gitsslnoverify", "false", Checks::Off),
            ("strictssl", "False", Checks::Off),
            ("strictssl", "true", Checks::Unseen),
            ("insecureskipverify", "true", Checks::Off),
            ("insecureskipverify", "false", Checks::Unseen),
            ("checkhostname", "no", Checks::HostnameOff),
            ("verify", "false", Checks::Unseen),
        ] {
            assert_eq!(setting(name, value), checks, "{name}={value}");
        }
        assert!(Checks::Off > Checks::HostnameOff && Checks::HostnameOff > Checks::Unseen);
    }
}

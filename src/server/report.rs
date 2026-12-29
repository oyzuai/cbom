use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

use crate::{
    crypto::name,
    cyclonedx::{property, serial},
    terminal_name, TOOL,
};

use super::{
    hello::{Offer, HYBRID},
    names,
    reply::{Failure, Reply, Selection},
    run::{Probe, TargetRun},
};

const EXCLUDED: &str = "SSL 3.0, NULL, anonymous, and export suites were not tested";
const NO_LEGACY: &str = "TLS 1.0, 1.1 and older TLS 1.2 suites not tested (--no-legacy)";
const ENCRYPTED: &str = "TLS 1.3 certificate not read (encrypted)";
const ONLY_13: &str =
    "Certificate not read (only TLS 1.3 answered, and its certificates are encrypted)";
const NOTICE: &str = "A firewall or load balancer may answer. The offers sample TLS settings and stop before authentication.";
const DIFFERENT: &str = "Different replies at this address";

const TLS: &str = "crypto:protocol:tls";

pub(super) struct Report {
    pub(super) targets: Vec<TargetRun<Reply>>,
    pub(super) timestamp: String,
    pub(super) no_legacy: bool,
    pub(super) allow_private: bool,
}

impl Report {
    pub(super) fn exit(&self) -> u8 {
        if self
            .targets
            .iter()
            .flat_map(|target| &target.offers)
            .any(|offer| offer.stop == Some(super::limits::Stop::Random))
        {
            return 1;
        }
        if self.unreached() > 0 {
            5
        } else {
            0
        }
    }

    fn unreached(&self) -> usize {
        self.targets
            .iter()
            .filter(|target| target.not_reached.is_some())
            .count()
    }

    fn limited(&self) -> usize {
        self.targets
            .iter()
            .filter(|target| target.hit_limit())
            .count()
    }

    pub(super) fn text(&self) -> String {
        let mut out = format!(
            "What answered at this address\nChecked at {}\n{NOTICE}\n",
            self.timestamp
        );
        for target in &self.targets {
            let authority = terminal_name(&name(&target.prepared.target.authority()));
            let _ = write!(out, "{authority} — ");
            if let Some(stop) = target.not_reached {
                let _ = writeln!(out, "not reached ({stop})");
            } else if let Ok((pin, count)) = target.prepared.pin {
                let _ = write!(out, "Asked {}", pin.socket());
                if count > 1 {
                    let _ = write!(
                        out,
                        " (1 of {count} addresses, the others were not checked)"
                    );
                }
                out.push('\n');
            }
            let sent = sent_offers(target);
            let _ = writeln!(
                out,
                "  TLS offers sent: {}",
                if sent.is_empty() { "none" } else { &sent }
            );
            for (index, probe) in target.offers.iter().enumerate() {
                let id = index as u8 + 1;
                let _ = writeln!(out, "  Offer {id}: {}", describe(id, probe));
                if let Some(reply) = &probe.value {
                    if let Some(picked) = reply.selected {
                        for (at, cert) in reply.chain.iter().enumerate() {
                            let _ = writeln!(
                                out,
                                "    {} certificate {} (SHA-256 {}): {}",
                                names::version(picked.version),
                                at + 1,
                                cert.fingerprint,
                                cert.algorithms.join(", "),
                            );
                            for gap in cert.gaps.iter().flatten() {
                                let _ = writeln!(out, "      {gap}");
                            }
                        }
                    }
                    if let Some(gap) = reply.gap.filter(|_| reply.selected.is_some()) {
                        let _ = writeln!(out, "    Further TLS evidence couldn't be read ({gap})");
                    }
                }
            }
            for note in notes(target) {
                let _ = writeln!(out, "  {note}");
            }
        }
        let total = self.targets.len();
        let _ = writeln!(out, "{EXCLUDED}");
        if self.no_legacy {
            let _ = writeln!(out, "{NO_LEGACY}");
        }
        let _ = writeln!(out, "{} of {total} targets not reached", self.unreached());
        let _ = writeln!(
            out,
            "{} of {total} targets stopped at a limit",
            self.limited()
        );
        out
    }

    pub(super) fn bill(&self) -> Value {
        let total = self.targets.len();
        let mut metadata = vec![
            property("mode", "server"),
            property(
                "allow-private",
                if self.allow_private { "true" } else { "false" },
            ),
            property("not-tested", EXCLUDED),
            property(
                "summary",
                &format!("{} of {total} targets not reached", self.unreached()),
            ),
            property(
                "summary",
                &format!("{} of {total} targets stopped at a limit", self.limited()),
            ),
            property("scope", NOTICE),
        ];
        if self.no_legacy {
            metadata.push(property("not-tested", NO_LEGACY));
        }
        let mut assets = BTreeMap::<String, Value>::new();
        let mut services = Vec::new();
        let mut dependencies = Vec::new();
        let mut compositions = Vec::new();
        for target in &self.targets {
            let endpoint = format!("tls://{}", target.prepared.target.authority());
            let reference = format!("service:{endpoint}");
            let mut properties = vec![property("offers-sent", &sent_offers(target))];
            if let Ok((pin, count)) = target.prepared.pin {
                properties.push(property("pinned-address", &pin.socket().to_string()));
                properties.push(property("distinct-addresses", &count.to_string()));
            }
            if let Some(stop) = target.not_reached {
                properties.push(property("not-reached", &stop.to_string()));
            }
            for note in notes(target) {
                properties.push(property("note", note));
            }
            let mut observed = BTreeSet::new();
            for (index, probe) in target.offers.iter().enumerate() {
                let id = index as u8 + 1;
                properties.push(property(&format!("offer-{id}"), &describe(id, probe)));
                let Some((reply, selected)) =
                    probe.value.as_ref().and_then(|r| Some((r, r.selected?)))
                else {
                    continue;
                };
                if let Some(gap) = reply.gap {
                    properties.push(property(&format!("offer-{id}-gap"), &gap.to_string()));
                }
                let observation = observation(&reference, id, selected);
                let protocol = assets.entry(TLS.to_owned()).or_insert_with(|| json!({
                    "bom-ref": TLS, "name": "TLS", "type": "cryptographic-asset",
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
                    "properties": [property("evidence", "server")],
                }));
                evidence(protocol, &observation);
                observed.insert(TLS.to_owned());
                for (position, certificate) in reply.chain.iter().enumerate() {
                    let cert_ref = format!("crypto:certificate:{}", certificate.fingerprint);
                    let observation = json!({
                        "service": reference, "offer": id, "version": names::version(selected.version),
                        "chain-position": position + 1,
                    });
                    let key_ref = certificate.public_fingerprint.as_ref().map(|fingerprint| {
                        let key_ref = format!("crypto:key:public-key:{fingerprint}");
                        let key = assets.entry(key_ref.clone()).or_insert_with(|| json!({
                            "bom-ref": key_ref, "name": "Public key", "type": "cryptographic-asset",
                            "cryptoProperties": {"assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {"type": "public-key",
                                    "fingerprint": {"alg": "SHA-256", "content": fingerprint}}},
                            "properties": [property("evidence", "server")]
                        }));
                        evidence(key, &observation);
                        key_ref
                    });
                    let mut related = Vec::new();
                    for algorithm in &certificate.algorithms {
                        let alg_ref = format!("crypto:algorithm:{}", algorithm.to_lowercase());
                        let asset = assets.entry(alg_ref.clone()).or_insert_with(|| json!({
                            "bom-ref": alg_ref, "name": algorithm, "type": "cryptographic-asset",
                            "cryptoProperties": {"assetType": "algorithm"},
                            "properties": [property("evidence", "server")]
                        }));
                        evidence(asset, &observation);
                        related.push(json!({"type": "algorithm", "ref": alg_ref}));
                    }
                    if let Some(key_ref) = key_ref {
                        related.push(json!({"type": "publicKey", "ref": key_ref}));
                    }
                    let asset = assets.entry(cert_ref.clone()).or_insert_with(|| json!({
                        "bom-ref": cert_ref, "name": "Presented certificate", "type": "cryptographic-asset",
                        "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                            "certificateFormat": "X.509",
                            "fingerprint": {"alg": "SHA-256", "content": certificate.fingerprint},
                            "relatedCryptographicAssets": related,
                        }},
                        "properties": [property("evidence", "server")]
                    }));
                    evidence(asset, &observation);
                    properties.push(property(&format!("offer-{id}-certificate"), &cert_ref));
                    for gap in certificate.gaps.iter().flatten() {
                        properties.push(property(&format!("offer-{id}-certificate-gap"), gap));
                    }
                    observed.insert(cert_ref);
                }
            }
            let coverage = if observed.is_empty() {
                "unknown"
            } else {
                "incomplete"
            };
            properties.push(property("coverage", coverage));
            if target.hit_limit() {
                properties.push(property("limit-reached", "true"));
            }
            services.push(
                json!({"bom-ref": reference, "name": target.prepared.target.authority(),
                "endpoints": [endpoint], "properties": properties}),
            );
            dependencies.push(json!({"ref": reference, "dependsOn": observed}));
            compositions.push(json!({"aggregate": coverage, "dependencies": [reference]}));
        }
        let mut document = json!({
            "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": TOOL,
                "version": env!("CARGO_PKG_VERSION")}]}, "properties": metadata},
            "services": services, "components": assets.into_values().collect::<Vec<_>>(),
            "dependencies": dependencies, "compositions": compositions,
        });
        document["serialNumber"] = json!(serial(&document));
        document["metadata"]["timestamp"] = json!(self.timestamp);
        document
    }
}

fn evidence(component: &mut Value, observation: &Value) {
    component["properties"]
        .as_array_mut()
        .expect("new asset has properties")
        .push(property("server-observation", &observation.to_string()));
}

fn sent_offers(target: &TargetRun<Reply>) -> String {
    target
        .offers
        .iter()
        .enumerate()
        .filter(|(_, probe)| probe.sent)
        .map(|(index, _)| (index + 1).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn describe(id: u8, probe: &Probe<Reply>) -> String {
    let offer = Offer::new(id);
    let requested = names::version(offer.version);
    if let Some(reply) = &probe.value {
        if let Some(picked) = reply.selected {
            let mut text = format!(
                "{} offered (picked {})",
                names::version(picked.version),
                names::suite(picked.suite)
            );
            if offer.version != picked.version {
                let _ = write!(text, ". {requested}: couldn't tell");
            }
            if let Some(group) = picked.group {
                let _ = write!(
                    text,
                    ". {} offered (selected before key exchange)",
                    names::group(group)
                );
            } else if offer.tls13() {
                text.push_str(". Group: couldn't tell (cookie-only retry)");
            }
            if let Some(signature) = picked.signature {
                let _ = write!(text, ". Signature scheme {}", names::signature(signature));
            }
            if id >= 5 {
                let _ = write!(
                    text,
                    ". From {} older suites offered together",
                    offer.suites.len()
                );
            }
            return text;
        }
        if reply.refused {
            return format!(
                "{requested} refused (fatal protocol_version alert on this connection)"
            );
        }
        if let Some(gap) = reply.gap {
            return unknown(offer, &gap.to_string());
        }
    }
    unknown(
        offer,
        &probe
            .stop
            .map_or_else(|| "no reply".to_owned(), |stop| stop.to_string()),
    )
}

fn unknown(offer: Offer, reason: &str) -> String {
    let version = names::version(offer.version);
    if offer.tls13() {
        let schedule = match offer.id {
            2 => "mixed",
            3 => "hybrid-only",
            _ => "classical-only",
        };
        format!("{version} {schedule}: couldn't tell ({reason})")
    } else {
        format!("{version}: couldn't tell ({reason})")
    }
}

fn notes(target: &TargetRun<Reply>) -> Vec<&'static str> {
    let mut notes = Vec::new();
    let reply = |id: usize| {
        target
            .offers
            .get(id - 1)
            .and_then(|probe| probe.value.as_ref())
    };
    let picked = |id| reply(id).and_then(|answer| answer.selected);
    let refused = |id| reply(id).is_some_and(|answer| answer.refused);
    let tls13 = (2..=4).any(|id| picked(id).is_some());
    if tls13 {
        notes.push(if [1, 5, 6, 7].into_iter().all(refused) {
            ONLY_13
        } else {
            ENCRYPTED
        });
    } else if picked(1).is_some() || picked(5).is_some() {
        let no_chain = [1, 5]
            .into_iter()
            .all(|id| reply(id).is_none_or(|r| r.chain.is_empty()));
        if no_chain {
            notes.push("Cleartext certificate not read");
        }
    }
    if (tls13 && (2..=4).any(refused))
        || matches!((picked(1), picked(5)), (Some(a), Some(b)) if a.version != b.version)
        || (picked(1).is_some() && refused(5))
        || (picked(5).is_some_and(|p| p.version == 0x0303) && refused(1))
    {
        notes.push(DIFFERENT);
    }
    if picked(2).is_some_and(|picked| picked.group == Some(HYBRID)) {
        notes.push("X25519MLKEM768 selected over the classical groups in the mixed offer");
    }
    if target.prepared.target.sni().is_none() && target.offers.iter().any(|probe| {
        probe.sent && probe.value.as_ref().is_none_or(|answer| {
            answer.selected.is_none() && !answer.refused
                && !matches!(answer.gap, Some(Failure::Transport(stop)) if stop.limit() && stop != super::limits::Stop::Timeout)
        })
    }) {
        notes.push("An IP literal sends no server name. If the server requires one, name its DNS target in a new authorized run.");
    }
    notes
}

fn observation(service: &str, offer: u8, selection: Selection) -> Value {
    let mut out = json!({
        "service": service, "offer": offer, "selection": "selected",
        "version": names::version(selection.version), "version-id": selection.version,
        "suite": names::suite(selection.suite), "suite-id": selection.suite,
    });
    if let Some(group) = selection.group {
        out["group-id"] = json!(group);
        out["group"] = json!(names::group(group));
    }
    if let Some(signature) = selection.signature {
        out["signature-id"] = json!(signature);
        out["signature"] = json!(names::signature(signature));
    }
    out
}

pub(super) fn utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = seconds / 86_400;
    let cycles = days / 146_097;
    let mut year = 1970 + cycles * 400;
    let mut day = days % 146_097;
    let leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    loop {
        let in_year = 365 + u64::from(leap(year));
        if day < in_year {
            break;
        }
        day -= in_year;
        year += 1;
    }
    let mut month = 1;
    for in_month in [
        31,
        28 + u64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ] {
        if day < in_month {
            break;
        }
        day -= in_month;
        month += 1;
    }
    let hours = seconds / 3_600 % 24;
    let minutes = seconds / 60 % 60;
    let seconds = seconds % 60;
    format!(
        "{year:04}-{month:02}-{:02}T{hours:02}:{minutes:02}:{seconds:02}Z",
        day + 1
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn tls12_report_keeps_the_signature_hash_and_unread_certificate_fields() {
        let pem = include_str!("../../tests/chrome_role_data/explicit-other.pem");
        let base64 = pem
            .lines()
            .filter(|line| !line.starts_with('-'))
            .collect::<String>();
        let der = crate::crypto::base64(base64.as_bytes()).unwrap();
        let certificate = crate::crypto::server_certificate(&der).unwrap();
        let target = super::super::address::Target::parse("127.0.0.1").unwrap();
        let pin = super::super::address::AddressPolicy::new(true)
            .pin(["127.0.0.1:443".parse().unwrap()], 443)
            .unwrap()
            .unwrap();
        let report = Report {
            targets: vec![TargetRun {
                prepared: super::super::run::Prepared {
                    target,
                    pin: Ok(pin),
                },
                not_reached: None,
                offers: vec![Probe {
                    sent: true,
                    got_certificate: true,
                    value: Some(Reply {
                        selected: Some(Selection {
                            version: 0x0303,
                            suite: 0xc02b,
                            group: Some(29),
                            signature: Some(0x0403),
                        }),
                        chain: vec![certificate],
                        ..Reply::default()
                    }),
                    ..Probe::default()
                }],
            }],
            timestamp: utc(UNIX_EPOCH),
            no_legacy: true,
            allow_private: true,
        };
        for written in [report.text(), report.bill().to_string()] {
            assert!(written.contains("ecdsa_sha256"), "{written}");
            assert!(!written.contains("ecdsa_secp256r1_sha256"), "{written}");
            assert!(
                written.contains("elliptic curve that is not known"),
                "{written}"
            );
        }
    }

    #[test]
    fn timestamp_changes_only_the_time_in_both_formats() {
        let mut report = Report {
            targets: Vec::new(),
            timestamp: utc(UNIX_EPOCH + Duration::from_secs(1_709_164_800)),
            no_legacy: false,
            allow_private: false,
        };
        assert_eq!(report.timestamp, "2024-02-29T00:00:00Z");
        let time = report.timestamp.clone();
        let first_text = report.text();
        let mut first = report.bill();
        report.timestamp = utc(UNIX_EPOCH + Duration::from_secs(1_709_251_200));
        assert_eq!(report.timestamp, "2024-03-01T00:00:00Z");
        let mut second = report.bill();
        first["metadata"]["timestamp"] = Value::Null;
        second["metadata"]["timestamp"] = Value::Null;
        assert_eq!(first, second);
        assert_eq!(first_text.replace(&time, &report.timestamp), report.text());
    }
}

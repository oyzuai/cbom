//! Signing metadata, never verification. In particular, the algorithm used
//! by an issuer to sign a certificate need not be the artifact's algorithm.

use super::{checksums, material, Cryptography, File};
use crate::rules::Unique;
use serde_json::Value;

const BROKEN: &str = "has release signing metadata that could not be read";
const KEY: &str = "has a signature whose signature algorithm is not stated separately from its key";
const LIMIT: &str = "has too many release signing records or too much encoded data";
const LOG: &str = "includes a transparency log entry whose inclusion was not checked";

fn decode(text: &str) -> Option<Vec<u8>> {
    material::strict_base64_len(text.bytes())?;
    material::base64(text.as_bytes())
}

fn json(bytes: &[u8]) -> Option<Value> {
    let Unique(value) = serde_json::from_slice(bytes).ok()?;
    Some(value)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> bool {
    let name = file.name();
    let bytes = file.bytes;
    if name.ends_with(".sig")
        && bytes.len() <= 64 << 10
        && std::str::from_utf8(bytes)
            .is_ok_and(|s| material::strict_base64_len(s.trim().bytes()).is_some())
    {
        into.missed(file.path,"has a detached .sig file whose format and signature algorithm cannot be inferred from base64");
        return true;
    }
    let bundle = name.ends_with(".sigstore.json")
        || (name.ends_with(".bundle")
            && bytes.trim_ascii_start().starts_with(b"{")
            && std::str::from_utf8(bytes).is_ok_and(|text| {
                [
                    "dev.sigstore.bundle",
                    "base64Signature",
                    "rekorBundle",
                    "dsseEnvelope",
                    "messageSignature",
                    "payloadType",
                ]
                .iter()
                .any(|marker| text.contains(marker))
            }));
    let oci = crate::image::is_blob(file.path) || matches!(name, "manifest.json" | "index.json");
    if !bundle && !oci {
        return false;
    }
    if !bundle {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return false;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return false;
        };
        if !["sigstore", "cosign", "in-toto", "dsse"]
            .iter()
            .any(|term| text.contains(term))
        {
            return false;
        }
    }
    if bytes.len() > 2 << 20 || file.budget.spend(bytes.len() * 4).is_none() {
        into.missed(file.path, LIMIT);
        return bundle;
    }
    let Some(value) = json(bytes) else {
        if bundle {
            into.missed(file.path, BROKEN)
        }
        return bundle;
    };
    let mut inventory = Inventory { into, file };
    if value["mediaType"]
        .as_str()
        .is_some_and(|s| s.starts_with("application/vnd.dev.sigstore.bundle"))
    {
        inventory.bundle(&value);
    } else if value.get("base64Signature").is_some() || value.get("rekorBundle").is_some() {
        inventory.legacy(&value);
    } else if value.get("payloadType").is_some() && value.get("signatures").is_some() {
        inventory.envelope(&value);
    } else if bundle {
        inventory.missed(BROKEN);
    } else {
        return inventory.manifest(&value);
    }
    true
}

struct Inventory<'a, 'b> {
    into: &'a mut Cryptography,
    file: &'a File<'b>,
}

impl Inventory<'_, '_> {
    fn missed(&mut self, why: &'static str) {
        self.into.missed(self.file.path, why)
    }
    fn note(&mut self, why: &'static str) {
        self.into.note(self.file.path, why)
    }
    fn list<'a>(&mut self, value: &'a Value, limit: usize) -> &'a [Value] {
        let Some(list) = value.as_array() else {
            self.missed(BROKEN);
            return &[];
        };
        if list.len() > limit || self.file.budget.spend(256 * list.len()).is_none() {
            self.missed(LIMIT);
            return &[];
        }
        list
    }
    fn digest(&mut self, name: &str, symbol: &str) {
        let name = match name {
            "SHA2_256" | "sha256" => "SHA-256",
            "SHA2_384" | "sha384" => "SHA-384",
            "SHA2_512" | "sha512" => "SHA-512",
            "SHA3_256" | "sha3-256" => "SHA3-256",
            "SHA3_384" | "sha3-384" => "SHA3-384",
            "SHA3_512" | "sha3-512" => "SHA3-512",
            _ => return self.missed("names an unrecognized release digest algorithm"),
        };
        checksums::record(self.into, self.file.path, name, symbol, None);
    }
    fn certificate(&mut self, value: &Value) {
        let Some(bytes) = value.as_str().and_then(decode) else {
            return self.missed(BROKEN);
        };
        if bytes.starts_with(b"-----BEGIN CERTIFICATE-----") {
            self.pem(&bytes)
        } else if !material::certificate(self.into, self.file, &bytes) {
            self.missed(BROKEN)
        }
    }
    fn pem(&mut self, bytes: &[u8]) {
        let file = File {
            bytes,
            ..*self.file
        };
        if !material::embedded(self.into, &file, true).pem {
            self.missed(BROKEN)
        }
    }
    fn bundle(&mut self, value: &Value) {
        self.note("contains Sigstore signing metadata, without checking the signature");
        if !matches!(
            value["mediaType"].as_str(),
            Some(
                "application/vnd.dev.sigstore.bundle.v0.3+json"
                    | "application/vnd.dev.sigstore.bundle+json;version=0.2"
                    | "application/vnd.dev.sigstore.bundle+json;version=0.1"
            )
        ) {
            self.missed("has an unfamiliar Sigstore bundle version");
        }
        let material = &value["verificationMaterial"];
        if let Some(cert) = material.get("certificate") {
            self.certificate(&cert["rawBytes"])
        }
        if let Some(chain) = material.get("x509CertificateChain") {
            for cert in self.list(&chain["certificates"], 16) {
                self.certificate(&cert["rawBytes"])
            }
        }
        if let Some(entries) = material.get("tlogEntries") {
            for entry in self.list(entries, 32) {
                if entry["logId"]["keyId"]
                    .as_str()
                    .and_then(decode)
                    .is_some_and(|id| id.len() == 32)
                {
                    self.note(LOG)
                } else {
                    self.missed(BROKEN)
                }
            }
        }
        if let Some(envelope) = value.get("dsseEnvelope") {
            self.envelope(envelope)
        }
        if let Some(message) = value.get("messageSignature") {
            self.missed(KEY);
            if message["signature"]
                .as_str()
                .and_then(decode)
                .is_none_or(|sig| sig.is_empty())
            {
                self.missed(BROKEN)
            }
            if let Some(name) = message["messageDigest"]["algorithm"].as_str() {
                self.digest(name, "Sigstore message digest");
            } else {
                self.missed(BROKEN)
            }
        }
        if value.get("dsseEnvelope").is_some() == value.get("messageSignature").is_some() {
            self.missed(BROKEN)
        }
    }
    fn envelope(&mut self, envelope: &Value) {
        self.note("contains a DSSE attestation, without checking its signatures");
        self.missed(KEY);
        let signatures = self.list(&envelope["signatures"], 64);
        if signatures.is_empty()
            || signatures.iter().any(|s| {
                s["sig"]
                    .as_str()
                    .and_then(decode)
                    .is_none_or(|sig| sig.is_empty())
            })
        {
            self.missed(BROKEN)
        }
        if envelope["payloadType"] != "application/vnd.in-toto+json" {
            return self.missed(BROKEN);
        }
        let Some(statement) = envelope["payload"]
            .as_str()
            .and_then(decode)
            .and_then(|body| json(&body))
        else {
            return self.missed(BROKEN);
        };
        for subject in self.list(&statement["subject"], 512) {
            let Some(digests) = subject["digest"].as_object() else {
                self.missed(BROKEN);
                continue;
            };
            if digests.len() > 16 || digests.is_empty() {
                self.missed(BROKEN);
                continue;
            }
            for name in digests.keys() {
                self.digest(name, "in-toto statement subject digest")
            }
        }
    }
    fn legacy(&mut self, value: &Value) {
        self.note("contains cosign signing metadata, without checking the signature");
        self.missed(KEY);
        if let Some(cert) = value.get("cert") {
            self.certificate(cert)
        }
        if let Some(bundle) = value.get("rekorBundle") {
            self.rekor(bundle)
        }
    }
    fn rekor(&mut self, value: &Value) {
        let Some(body) = value["Payload"]["body"]
            .as_str()
            .and_then(decode)
            .and_then(|bytes| json(&bytes))
        else {
            return self.missed(BROKEN);
        };
        self.note(LOG);
        if let Some(name) = body["spec"]["data"]["hash"]["algorithm"].as_str() {
            self.digest(name, "cosign logged artifact digest");
        }
    }

    fn manifest(&mut self, value: &Value) -> bool {
        let mut found = false;
        for key in ["layers", "manifests", "blobs"] {
            let Some(items) = value.get(key) else {
                continue;
            };
            for entry in self.list(items, 1024) {
                let annotations = &entry["annotations"];
                let signature = annotations.get("dev.cosignproject.cosign/signature");
                let bundle = annotations.get("dev.sigstore.cosign/bundle");
                let media = entry["mediaType"].as_str().unwrap_or_default();
                let signed = matches!(
                    media,
                    "application/vnd.dev.cosign.simplesigning.v1+json"
                        | "application/vnd.dsse.envelope.v1+json"
                        | "application/vnd.in-toto+json"
                ) || media.starts_with("application/vnd.dev.sigstore.bundle");
                if !signed && signature.is_none() && bundle.is_none() {
                    continue;
                }
                found = true;
                self.note("contains an OCI cosign signature or attestation descriptor, without checking it");
                self.missed(KEY);
                if let Some((algorithm, _)) =
                    entry["digest"].as_str().and_then(|d| d.split_once(':'))
                {
                    self.digest(algorithm, "OCI signing layer digest")
                } else {
                    self.missed(BROKEN)
                }
                for key in [
                    "dev.sigstore.cosign/certificate",
                    "dev.sigstore.cosign/chain",
                ] {
                    if let Some(pem) = annotations.get(key).and_then(Value::as_str) {
                        self.pem(pem.as_bytes())
                    }
                }
                if let Some(bundle) = bundle {
                    match bundle.as_str().and_then(|text| json(text.as_bytes())) {
                        Some(value) => self.rekor(&value),
                        None => self.missed(BROKEN),
                    }
                }
            }
        }
        found
    }
}

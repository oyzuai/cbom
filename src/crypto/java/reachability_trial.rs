//! Design experiment only. See docs/reachability.md. Nothing in this
//! module changes the inventory or treats an unproved call as absent.

use super::{class::Reader, flow, Class};
use crate::{walk, Detector, File, Look, Outcome, State};
use std::collections::{BTreeMap, BTreeSet};

const SAMPLE: &[u8] = include_bytes!("../../../tests/made/jvm/reachability.class");

#[test]
fn two_calls_one_path() {
    let mut graph = Graph::default();
    walk::bytes(
        SAMPLE,
        "Trial.class",
        &mut [&mut graph],
        walk::Limits::default(),
    );
    assert_eq!(graph.counts(false), [1, 0, 1]);
    // This fixture alone has a declared, exhaustive entry set.
    assert_eq!(graph.counts(true), [1, 1, 0]);
    graph.unread("Trial.class", "incomplete");
    assert_eq!(graph.counts(true), [0, 0, 2]);
}

#[test]
fn measurement() {
    let Some(path) = std::env::var_os("CBOM_TRIAL_JAR") else {
        return;
    };
    let mut graph = Graph::default();
    let start = std::time::Instant::now();
    walk::artifact(
        path.as_ref(),
        "sample.jar",
        &mut [&mut graph],
        walk::Limits::default(),
    );
    let counts = graph.counts(false);
    println!(
        "classes={} methods={} roots={} edges={} counts={counts:?} incomplete={} elapsed_ms={}",
        graph.classes.len(),
        graph.calls.len(),
        graph.roots.len(),
        graph.edges,
        graph.incomplete,
        start.elapsed().as_millis()
    );
    for site in &graph.sites {
        println!(
            "{} {}:{} {}",
            graph.status(&site.caller, false),
            crate::printable(&format!(
                "{}.{}{}",
                site.caller.0, site.caller.1, site.caller.2
            )),
            site.offset,
            site.api
        );
    }
}

#[derive(Clone, PartialOrd, Ord, PartialEq, Eq)]
struct Method(String, String, String);

struct Site {
    caller: Method,
    offset: usize,
    api: &'static str,
}

#[derive(Default)]
struct Graph {
    classes: BTreeSet<String>,
    calls: BTreeMap<Method, Vec<Method>>,
    edges: usize,
    roots: Vec<Method>,
    reached: BTreeSet<Method>,
    sites: Vec<Site>,
    kept: usize,
    incomplete: bool,
    duplicate: bool,
    dynamic: bool,
    external: bool,
}

fn factory(owner: &str, name: &str) -> Option<&'static str> {
    if name != "getInstance" {
        return None;
    }
    Some(match owner {
        "java/security/MessageDigest" => "MessageDigest",
        "java/security/Signature" => "Signature",
        "java/security/KeyStore" => "KeyStore",
        "java/security/KeyFactory" => "KeyFactory",
        "java/security/KeyPairGenerator" => "KeyPairGenerator",
        "javax/crypto/Cipher" => "Cipher",
        "javax/crypto/Mac" => "Mac",
        "javax/crypto/SecretKeyFactory" => "SecretKeyFactory",
        "javax/crypto/KeyGenerator" => "KeyGenerator",
        "javax/net/ssl/SSLContext" => "SSLContext",
        _ => return None,
    })
}

impl Graph {
    fn method(&mut self, file: &File, owner: &str, name: &str, descriptor: &str) -> Option<Method> {
        let size = owner.len() + name.len() + descriptor.len();
        if size > 2048 {
            return None;
        }
        // Includes the cost of a queue and set entry in the later traversal.
        let charge = 512 + size * 4;
        self.kept += charge;
        if self.kept > 256 << 20 {
            return None;
        }
        file.budget.spend(charge)?;
        Some(Method(
            owner.to_owned(),
            name.to_owned(),
            descriptor.to_owned(),
        ))
    }

    fn class(&mut self, file: &File) -> Option<()> {
        file.budget.spend(file.bytes.len())?;
        file.bytes.strip_prefix(b"\xca\xfe\xba\xbe")?;
        let class = Class::read(file.bytes, file.budget)?;
        if class.name.len() > 1024 {
            return None;
        }
        if !self.classes.insert(class.name.to_owned()) {
            self.duplicate = true;
            return None;
        }
        for method in &class.methods {
            let id = self.method(file, class.name, method.name, method.kind)?;
            if method.name == "main"
                && method.kind == "([Ljava/lang/String;)V"
                && method.flags & 9 == 9
            {
                self.roots.push(id.clone());
            }
            let mut calls = Vec::new();
            if let Some(code) = &method.code {
                let mut reader = Reader::new(code.bytes);
                while reader.at < code.bytes.len() {
                    let offset = reader.at;
                    let (opcode, _) = flow::instruction(&mut reader, offset)?;
                    file.budget.spend(reader.at - offset)?;
                    match opcode {
                        0xb6 | 0xb9 | 0xba => self.dynamic = true,
                        0xb7 | 0xb8 => {
                            let mut operand = Reader::new(&code.bytes[offset + 1..]);
                            let (owner, name, descriptor) = class.member(operand.u2()?)?;
                            if let Some(api) = factory(owner, name).filter(|_| opcode == 0xb8) {
                                if self.sites.len() >= 10000 {
                                    return None;
                                }
                                let caller =
                                    self.method(file, class.name, method.name, method.kind)?;
                                self.sites.push(Site {
                                    caller,
                                    offset,
                                    api,
                                });
                            } else {
                                calls.push(self.method(file, owner, name, descriptor)?);
                                self.edges += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
            if self.calls.insert(id, calls).is_some() {
                return None;
            }
        }
        Some(())
    }

    fn status(&self, caller: &Method, closed: bool) -> &'static str {
        if self.duplicate {
            "unknown(duplicate-class)"
        } else if self.incomplete {
            "unknown(incomplete)"
        } else if self.reached.contains(caller) {
            "reached"
        } else if self.roots.is_empty() {
            "unknown(no-main)"
        } else if self.dynamic {
            "unknown(dynamic-dispatch)"
        } else if self.external {
            "unknown(missing-method)"
        } else if !closed {
            "unknown(open-entry-set)"
        } else {
            "not-reached"
        }
    }

    fn counts(&self, closed: bool) -> [usize; 3] {
        let mut counts = [0; 3];
        for site in &self.sites {
            let index = match self.status(&site.caller, closed) {
                "reached" => 0,
                "not-reached" => 1,
                _ => 2,
            };
            counts[index] += 1;
        }
        counts
    }
}

impl Detector for Graph {
    fn name(&self) -> &'static str {
        "trial"
    }
    fn version(&self) -> &'static str {
        "1"
    }
    fn covers(&self) -> &'static [&'static str] {
        &["JVM direct calls"]
    }
    fn begin(&mut self) {
        *self = Self::default()
    }
    fn file(&mut self, file: &File) -> Look {
        // A damaged class cannot rule out a path. Still inventory later classes.
        if file.path.ends_with(".class")
            && (self.kept > 256 << 20 || self.classes.len() >= 20000 || self.class(file).is_none())
        {
            self.incomplete = true;
        }
        Ok(())
    }
    fn unread(&mut self, _: &str, _: &str) {
        self.incomplete = true
    }
    fn finish(&mut self) -> Outcome {
        let mut stack: Vec<_> = self.roots.iter().collect();
        while let Some(id) = stack.pop() {
            if self.reached.contains(id) {
                continue;
            }
            if let Some(edges) = self.calls.get(id) {
                self.reached.insert(id.clone());
                stack.extend(edges);
            } else {
                self.external = true
            }
        }
        let reason = if self.incomplete {
            "input or budget incomplete"
        } else {
            "only direct edges from main were considered"
        };
        Outcome {
            state: State::Partial,
            reason: None,
            parts: vec![reason.to_owned()],
            findings: vec![],
        }
    }
}

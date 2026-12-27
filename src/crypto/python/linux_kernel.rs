//! The addresses given to sockets whose family is AF_ALG.

use super::{Arg, Asker, Evidence, Node, Term};
use crate::crypto::{linux_kernel as kernel, name, MORE_PLACES};

impl Asker<'_, '_> {
    pub(super) fn kernel_socket(&mut self, path: &str, from: (u32, u32), number: u32) -> bool {
        if !matches!(path, "socket.socket" | "socket.socket().bind") {
            return false;
        }
        let Some(families) = self.arg(from, Arg(0, "family")) else {
            return false;
        };
        let known = families.iter().any(|family| match family {
            Term::Library { path, from: None } => {
                matches!(
                    self.program.names.text(*path),
                    "socket.AF_ALG" | "socket.PF_ALG" | "socket.AddressFamily.AF_ALG"
                )
            }
            Term::Int(family) => *family == i64::from(kernel::FAMILY),
            _ => false,
        });
        if !known {
            return false;
        }
        if !self.kernel_sockets.contains_key(&from)
            && !self.into.keep(size_of::<((u32, u32), bool)>() * 2)
        {
            self.missed(MORE_PLACES);
            return true;
        }
        *self.kernel_sockets.entry(from).or_default() |= path.ends_with(".bind");
        if path == "socket.socket" {
            return true;
        }
        let Some(addresses) = self.arg((self.module, number), Arg(0, "address")) else {
            self.missed(kernel::CHOSEN);
            return true;
        };
        for address in addresses.iter() {
            let Term::Many(module, node) = *address else {
                self.missed(kernel::CHOSEN);
                continue;
            };
            let file = &self.program.modules[module as usize];
            let Node::List(start, count @ 2..=4) = file.nodes[node as usize] else {
                self.missed(kernel::UNREAD);
                continue;
            };
            let fields = file.part(start, count);
            let (kind, algorithm) = (fields[0], fields[1]);
            let kinds = self.program.terms(module, kind);
            let [Term::Text(kind)] = kinds.as_slice() else {
                self.missed(kernel::CHOSEN);
                continue;
            };
            let Some(class) = kernel::class(self.program.names.text(*kind).as_bytes()) else {
                self.missed(kernel::UNREAD);
                continue;
            };
            let algorithms = self.program.terms(module, algorithm);
            for algorithm in algorithms.iter() {
                let Term::Text(algorithm) = *algorithm else {
                    self.missed(kernel::CHOSEN);
                    continue;
                };
                let text = self.program.names.text(algorithm);
                self.program.steps = self.program.steps.saturating_sub(32 + text.len() as u64);
                if self.program.steps == 0 {
                    self.missed(crate::SPENT);
                    return true;
                }
                if kernel::checksum(text) {
                    continue;
                }
                let Some(selection) = kernel::parse(text).filter(|found| found.class == class)
                else {
                    self.missed(kernel::name_reason(text));
                    continue;
                };
                let symbol = format!("AF_ALG socket.bind: {}", name(text));
                for algorithm in selection.algorithms() {
                    self.found(algorithm, None, &symbol, Evidence::OwnCall);
                }
            }
        }
        true
    }

    pub(super) fn finish_kernel_sockets(&mut self) {
        for ((module, _), bound) in std::mem::take(&mut self.kernel_sockets) {
            let path = &self.program.modules[module as usize].path;
            kernel::source_code::handled(self.into, path);
            if !bound {
                self.into.missed(path, kernel::CHOSEN);
            }
        }
    }
}

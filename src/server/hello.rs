const MODERN_12: &[u16] = &[0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030];
const TLS13: &[u16] = &[0x1301, 0x1302, 0x1303];
const OLD_12: &[u16] = &[
    0xc009, 0xc00a, 0xc013, 0xc014, 0x0033, 0x0039, 0xc023, 0xc024, 0xc027, 0xc028, 0x003c, 0x003d,
    0x0067, 0x006b, 0x009e, 0x009f, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a, 0xc012, 0xc008, 0x0005,
    0xc011, 0xc007,
];
const OLD_10: &[u16] = &[
    0xc009, 0xc00a, 0xc013, 0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0x000a, 0xc012, 0xc008, 0x0005,
    0xc011, 0xc007,
];
const CLASSICAL: &[u16] = &[0x001d, 0x0017, 0x0018];
pub(super) const HYBRID: u16 = 0x11ec;
const MIXED: &[u16] = &[0x001d, 0x0017, 0x0018, HYBRID];
const SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0809, 0x080a, 0x0401, 0x0501,
];

pub(super) fn uses_ecdh(suite: u16) -> bool {
    matches!(
        suite,
        0xc007..=0xc00a
            | 0xc011..=0xc014
            | 0xc023
            | 0xc024
            | 0xc027
            | 0xc028
            | 0xc02b
            | 0xc02c
            | 0xc02f
            | 0xc030
            | 0xcca8
            | 0xcca9
    )
}

#[derive(Clone, Copy)]
pub(super) struct Offer {
    pub(super) id: u8,
    pub(super) version: u16,
    pub(super) suites: &'static [u16],
    pub(super) groups: &'static [u16],
}

impl Offer {
    pub(super) fn new(id: u8) -> Self {
        let (version, suites, groups) = match id {
            1 => (0x0303, MODERN_12, CLASSICAL),
            2 => (0x0304, TLS13, MIXED),
            3 => (0x0304, TLS13, &[HYBRID][..]),
            4 => (0x0304, TLS13, CLASSICAL),
            5 => (0x0303, OLD_12, CLASSICAL),
            6 => (0x0302, OLD_10, CLASSICAL),
            7 => (0x0301, OLD_10, CLASSICAL),
            _ => unreachable!("TLS offers are numbered 1 through 7"),
        };
        Self {
            id,
            version,
            suites,
            groups,
        }
    }

    pub(super) fn tls13(self) -> bool {
        self.version == 0x0304
    }

    pub(super) fn allows_suite(self, version: u16, suite: u16) -> bool {
        self.suites.contains(&suite)
            && version <= self.version
            && version
                >= if self.tls13() || !OLD_10.contains(&suite) {
                    self.version
                } else {
                    0x0301
                }
    }

    pub(super) fn allows_signature(self, suite: u16, id: u16) -> bool {
        let compatible = match suite {
            0xc02b | 0xc02c | 0xcca9 => matches!(id, 0x0403 | 0x0503 | 0x0807),
            0xc02f | 0xc030 | 0xcca8 => {
                matches!(id, 0x0401 | 0x0501 | 0x0804 | 0x0805 | 0x0809 | 0x080a)
            }
            _ => false,
        };
        self.suites.contains(&suite) && SIGNATURES.contains(&id) && compatible
    }

    pub(super) fn hello(self, name: Option<&str>, random: [u8; 32]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(name) = name {
            let mut sni = Vec::new();
            push_u16(&mut sni, (3 + name.len()) as u16);
            sni.push(0);
            vector(&mut sni, name.as_bytes());
            extension(&mut extensions, 0, &sni);
        }
        if self.tls13() {
            extension(&mut extensions, 43, &[2, 3, 4]);
        }
        extension(&mut extensions, 10, &codes(self.groups.iter().copied()));
        if self.id <= 5 {
            let sha1 = if self.id == 5 {
                &[0x0201, 0x0203][..]
            } else {
                &[]
            };
            extension(
                &mut extensions,
                13,
                &codes(SIGNATURES.iter().chain(sha1).copied()),
            );
        }
        if self.tls13() {
            extension(&mut extensions, 51, &[0, 0]);
        } else {
            extension(&mut extensions, 11, &[1, 0]);
            extension(&mut extensions, 23, &[]);
            extension(&mut extensions, 0xff01, &[0]);
        }
        let mut body = Vec::new();
        push_u16(&mut body, self.version.min(0x0303));
        body.extend(random);
        body.push(0);
        body.extend(codes(self.suites.iter().copied()));
        body.extend([1, 0]);
        vector(&mut body, &extensions);
        let len = (body.len() as u32).to_be_bytes();
        let mut wire = vec![22, 3, 1];
        push_u16(&mut wire, (body.len() + 4) as u16);
        wire.push(1);
        wire.extend(&len[1..]);
        wire.extend(body);
        wire
    }
}

fn push_u16(out: &mut Vec<u8>, number: u16) {
    out.extend(number.to_be_bytes());
}

fn vector(out: &mut Vec<u8>, data: &[u8]) {
    push_u16(out, data.len() as u16);
    out.extend(data);
}

fn extension(out: &mut Vec<u8>, id: u16, data: &[u8]) {
    push_u16(out, id);
    vector(out, data);
}

fn codes(values: impl Iterator<Item = u16>) -> Vec<u8> {
    let mut out = Vec::new();
    vector(
        &mut out,
        &values.flat_map(u16::to_be_bytes).collect::<Vec<_>>(),
    );
    out
}

#[cfg(test)]
#[path = "hello_tests.rs"]
mod tests;

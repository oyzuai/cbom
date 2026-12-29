//! Self-contained synthetic system policy metadata. Nothing from a Windows installation.
use super::{scan, state, used, Limits};
struct Image(Vec<u8>);
fn put(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes())
}
impl Image {
    fn new() -> Self {
        let mut d = vec![0; 4128];
        d[..4].copy_from_slice(b"regf");
        put(&mut d, 4, 1);
        put(&mut d, 8, 1);
        put(&mut d, 20, 1);
        put(&mut d, 24, 5);
        put(&mut d, 32, 1);
        put(&mut d, 40, 4096);
        put(&mut d, 44, 1);
        d[4096..4100].copy_from_slice(b"hbin");
        put(&mut d, 4104, 4096);
        Self(d)
    }
    fn cell(&mut self, d: &[u8]) -> u32 {
        let id = self.0.len();
        let len = (d.len() + 4).next_multiple_of(8);
        self.0.extend((-(len as i32)).to_le_bytes());
        self.0.extend(d);
        self.0.resize(id + len, 0);
        (id - 4096) as u32
    }
    fn node(&mut self, name: &str, children: &[u32], setting: Option<(&str, u32)>) -> u32 {
        let mut n = vec![0; 76];
        n[..2].copy_from_slice(b"nk");
        n[2] = 0x20;
        for i in [16, 28, 32, 40, 44, 48] {
            put(&mut n, i, u32::MAX)
        }
        if !children.is_empty() {
            let mut list = vec![b'l', b'h', children.len() as u8, 0];
            for &id in children {
                list.extend(id.to_le_bytes());
                list.extend([0; 4]);
            }
            put(&mut n, 20, children.len() as u32);
            put(&mut n, 28, self.cell(&list));
        }
        if let Some((key, value)) = setting {
            let mut vk = vec![0; 20];
            vk[..2].copy_from_slice(b"vk");
            vk[2] = key.len() as u8;
            vk[16] = 1;
            put(&mut vk, 4, 0x80000004);
            put(&mut vk, 8, value);
            put(&mut vk, 12, 4);
            vk.extend(key.as_bytes());
            let v = self.cell(&vk);
            put(&mut n, 36, 1);
            put(&mut n, 40, self.cell(&v.to_le_bytes()));
        }
        n[72] = name.len() as u8;
        n.extend(name.as_bytes());
        let id = self.cell(&n);
        for child in children {
            put(&mut self.0, 4100 + *child as usize + 16, id)
        }
        id
    }
    fn chain(&mut self, path: &str, value: &str, number: u32) -> u32 {
        let mut parts = path.rsplit('\\');
        let mut id = self.node(parts.next().unwrap(), &[], Some((value, number)));
        for name in parts {
            id = self.node(name, &[id], None)
        }
        id
    }
    fn finish(mut self, name: &str, children: &[u32]) -> Vec<u8> {
        let root = self.node(name, children, None);
        self.0[root as usize + 4102] |= 4;
        put(&mut self.0, 36, root);
        let tail = 8192 - self.0.len();
        self.0.extend((tail as u32).to_le_bytes());
        self.0.resize(8192, 0);
        let sum = self.0[..508]
            .as_chunks::<4>()
            .0
            .iter()
            .fold(0, |s, &c| s ^ u32::from_le_bytes(c));
        put(&mut self.0, 508, sum);
        self.0
    }
}

#[test]
fn policy_hive_active_control_set_matches_export() {
    let mut h = Image::new();
    let current = h.chain("Select", "Current", 2);
    let ignored = h.chain(
        r"ControlSet001\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128",
        "Enabled",
        1,
    );
    let policy = h.chain(
        r"ControlSet002\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server",
        "Enabled",
        1,
    );
    let mut bytes = h.finish("SYSTEM", &[current, ignored, policy]);
    let answer = scan("SYSTEM", &bytes, Limits::default());
    let expected=scan("example.reg",br#"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server]
"Enabled"=dword:00000001"#,Limits::default());
    assert_eq!(used(&answer), ["TLS"], "{answer}");
    assert_eq!(used(&expected), used(&answer));
    assert_eq!(
        expected["findings"]["cryptography"][0]["versions"],
        answer["findings"]["cryptography"][0]["versions"]
    );
    let id = policy as usize + 4100;
    let list = u32::from_le_bytes(bytes[id + 28..id + 32].try_into().unwrap()) as usize;
    put(&mut bytes, list + 4104, policy);
    let bad = scan("SYSTEM", &bytes, Limits::default());
    assert_ne!(state(&bad), "covered");
    assert!(used(&bad).is_empty());
}

#[test]
fn policy_hive_only_explicit_machine_paths() {
    let mut h = Image::new();
    let allowed = h.chain(
        r"Microsoft\.NETFramework\v4.0.30319",
        "SchUseStrongCrypto",
        1,
    );
    let other = h.chain(r"Other\SCHANNEL\Ciphers\RC4", "private-marker", 1);
    let bytes = h.finish("SOFTWARE", &[allowed, other]);
    let answer = scan("SOFTWARE", &bytes, Limits::default());
    let expected = scan(
        "sample.reg",
        br#"[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\.NETFramework\v4.0.30319]
"SchUseStrongCrypto"=dword:00000001"#,
        Limits::default(),
    );
    for value in [answer, expected] {
        assert!(value.to_string().contains("SchUseStrongCrypto"), "{value}");
        assert!(used(&value).is_empty());
        assert!(!value.to_string().contains("private-marker"));
    }
    for other_name in ["other.bin", "SAM", "SECURITY"] {
        let wrong = scan(other_name, &bytes, Limits::default());
        assert!(!wrong.to_string().contains("SchUseStrongCrypto"));
        assert!(!wrong.to_string().contains("private-marker"));
        assert!(used(&wrong).is_empty());
    }
    assert_ne!(
        state(&scan("SOFTWARE", &bytes[..4500], Limits::default())),
        "covered"
    );
    assert_ne!(
        state(&scan(
            "SOFTWARE",
            &bytes,
            Limits {
                work: 64,
                ..Limits::default()
            }
        )),
        "covered"
    );
}
#[test]
fn policy_hive_fips_is_a_policy_not_an_algorithm() {
    let mut h = Image::new();
    let current = h.chain("Select", "Current", 1);
    let policy = h.chain(
        r"ControlSet001\Control\Lsa\FipsAlgorithmPolicy",
        "Enabled",
        1,
    );
    let bytes = h.finish("SYSTEM", &[current, policy]);
    let value = scan("SYSTEM", &bytes, Limits::default());
    assert!(value.to_string().contains("FIPS"), "{value}");
    assert!(used(&value).is_empty());
}

#[test]
fn policy_hive_cipher_and_deep_indexes() {
    let mut h = Image::new();
    let current = h.chain("Select", "Current", 1);
    let policy = h.chain(
        r"ControlSet001\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128",
        "Enabled",
        1,
    );
    let mut index = u32::MAX;
    for _ in 0..16 {
        let mut ri = vec![b'r', b'i', 1, 0];
        ri.extend(index.to_le_bytes());
        index = h.cell(&ri);
    }
    let mut bytes = h.finish("SYSTEM", &[current, policy]);
    let answer = scan("SYSTEM", &bytes, Limits::default());
    let reg=scan("sample.reg",br#"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128]
"Enabled"=dword:00000001"#,Limits::default());
    assert!(!used(&reg).is_empty(), "{reg}");
    assert_eq!(used(&reg), used(&answer));
    let root = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;
    put(&mut bytes, 4100 + root + 28, index);
    let answer = scan("SYSTEM", &bytes, Limits::default());
    assert!(
        answer.to_string().contains("nested hive indexes"),
        "{answer}"
    );
}

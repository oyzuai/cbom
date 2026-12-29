//! Network entry points belong to the live command. This test also runs on Windows and macOS.
use proc_macro2::{TokenStream, TokenTree};
use std::{collections::BTreeSet, fs, path::Path, process::Command};

const APPROVED: &str = include_str!("server_crates.txt");

fn network_token(tokens: TokenStream) -> Option<String> {
    network_path(tokens, false)
}

fn network_path(tokens: TokenStream, mut importing: bool) -> Option<String> {
    let tokens: Vec<_> = tokens.into_iter().collect();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Group(group) => {
                if let Some(name) = network_path(group.stream(), importing) {
                    return Some(name);
                }
            }
            TokenTree::Ident(id) => {
                let id = id.to_string();
                let name = id.strip_prefix("r#").unwrap_or(&id);
                if matches!(name, "use" | "extern") {
                    importing = true;
                }
                let mut after = tokens.iter().skip(at + 1);
                let qualified =
                    after.next().is_some_and(is_colon) && after.next().is_some_and(is_colon);
                let member = qualified.then(|| after.next()).flatten();
                if name == "net" && (importing || qualified) && !member.is_some_and(address_types) {
                    return Some(id);
                }
                if (importing || qualified)
                    && matches!(
                        name,
                        "socket2" | "reqwest" | "ureq" | "curl" | "hyper" | "WinSock"
                    )
                {
                    return Some(id);
                }
                if matches!(
                    name,
                    "TcpStream"
                        | "TcpListener"
                        | "UdpSocket"
                        | "ToSocketAddrs"
                        | "to_socket_addrs"
                        | "getaddrinfo"
                        | "getnameinfo"
                        | "gethostbyname"
                        | "UnixStream"
                        | "UnixListener"
                ) {
                    return Some(id);
                }
                if name == "process"
                    && (importing || qualified)
                    && !member.is_some_and(|token| {
                        matches!(
                            token.to_string().as_str(),
                            "ExitCode" | "id" | "exit" | "geteuid"
                        )
                    })
                {
                    return Some(id);
                }
            }
            TokenTree::Punct(mark) if mark.as_char() == ';' => importing = false,
            TokenTree::Literal(_) | TokenTree::Punct(_) => {}
        }
    }
    None
}

fn address_types(token: &TokenTree) -> bool {
    match token {
        TokenTree::Ident(id) => matches!(id.to_string().as_str(), "IpAddr" | "Ipv4Addr" | "Ipv6Addr"),
        TokenTree::Group(group) => group.stream().into_iter().all(|token| {
            matches!(token, TokenTree::Punct(mark) if mark.as_char() == ',')
                || matches!(token, TokenTree::Ident(id) if matches!(id.to_string().as_str(), "IpAddr" | "Ipv4Addr" | "Ipv6Addr"))
        }),
        _ => false,
    }
}

fn is_colon(token: &TokenTree) -> bool {
    matches!(token, TokenTree::Punct(mark) if mark.as_char() == ':')
}

fn package_names(lock: &str) -> BTreeSet<&str> {
    lock.split("[[package]]")
        .skip(1)
        .map(|entry| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
                .expect("package has a name")
        })
        .collect()
}

#[test]
fn only_server_can_use_network_apis_and_the_crate_list_is_reviewed() {
    fn check(folder: &Path, excluded: &Path) {
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path == excluded {
                continue;
            }
            if entry.file_type().unwrap().is_dir() {
                check(&path, excluded);
            } else if path.extension().is_some_and(|suffix| suffix == "rs") {
                let source = fs::read_to_string(&path).unwrap();
                let tokens = source
                    .parse()
                    .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                assert_eq!(network_token(tokens), None, "{}", path.display());
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    check(&root, &root.join("server"));
    let approved = APPROVED.lines().collect::<BTreeSet<_>>();
    assert_eq!(package_names(include_str!("../Cargo.lock")), approved);
}

#[test]
fn the_offline_boundary_checks_catch_a_network_import_and_an_extra_crate() {
    for source in [
        "use std :: net as internal;",
        "use std::{io, net::{self as transport}};",
        "use curl as transport;",
        "let client = curl::easy::Easy::new();",
        "use std::process::{Command as Child};",
        "use std::{io, process};",
        "let _ = std::process::Command::new(\"curl\");",
    ] {
        assert!(network_token(source.parse().unwrap()).is_some(), "{source}");
    }
    assert!(network_token("let _ = \"std::net\";".parse().unwrap()).is_none());
    let lock = format!(
        "{}\n[[package]]\nname = \"new-crate\"\n",
        include_str!("../Cargo.lock")
    );
    let approved = APPROVED.lines().collect::<BTreeSet<_>>();
    assert_eq!(
        package_names(&lock)
            .difference(&approved)
            .copied()
            .collect::<Vec<_>>(),
        ["new-crate"]
    );
}

#[test]
fn an_offline_reader_can_name_the_command_it_parses() {
    let reader = "fn curl() {} fn parse() { curl(); let tag = \"curl\"; }";
    assert_eq!(network_token(reader.parse().unwrap()), None);
    let addresses = "use std::net::{Ipv4Addr, Ipv6Addr};";
    assert_eq!(network_token(addresses.parse().unwrap()), None);
    let socket = "use std::net::{Ipv4Addr, TcpStream};";
    assert!(network_token(socket.parse().unwrap()).is_some());
}

#[test]
fn the_dialer_needs_a_type_only_address_policy_can_construct() {
    let folder = std::env::temp_dir().join(format!("cbom-checked-address-{}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    let file = folder.join("proof.rs");
    let address_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server/address.rs");
    let compile = |body| {
        let program = format!(
            r##"
            mod server {{
                #[path = r#"{}"#]
                mod address;
                mod caller {{
                    use super::address;
                    use std::{{net::SocketAddr, time::Duration}};
                    pub fn dial(raw: SocketAddr) {{ {} }}
                }}
            }}
            "##,
            address_file.display(),
            body
        );
        fs::write(&file, program).unwrap();
        Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args([
                "--crate-name",
                "checked_address",
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit",
                "metadata",
                "--out-dir",
            ])
            .arg(&folder)
            .arg(&file)
            .output()
            .unwrap()
    };
    let good = compile(
        "let (checked, _) = address::AddressPolicy::new(true).pin([raw], raw.port()).unwrap().unwrap();
         let _ = address::connect(checked, Duration::from_millis(1));"
    );
    let raw = compile("let _ = address::connect(raw, Duration::from_millis(1));");
    let forged = compile("let _ = address::Checked(raw, address::Decision::Public);");
    fs::remove_dir_all(&folder).unwrap();
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert!(!raw.status.success());
    assert!(String::from_utf8_lossy(&raw.stderr).contains("E0308"));
    assert!(!forged.status.success());
    let error = String::from_utf8_lossy(&forged.stderr);
    assert!(
        error.contains("`Checked`") && error.contains("private"),
        "{error}"
    );
}

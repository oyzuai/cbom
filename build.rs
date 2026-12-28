//! Makes the version of what reads artifacts out of its own source, so that an
//! answer that was kept is never taken for one of another reader. A number that
//! people raise is forgotten, and two changes at once raise it to the same.

use proc_macro2::{TokenStream, TokenTree};
use std::{collections::BTreeSet, env, fmt::Write as _, fs, io, path::Path, path::PathBuf};

fn main() -> io::Result<()> {
    // How files are opened and unpacked is up to the libraries too, and to what
    // of them is asked for.
    let mut files = vec![PathBuf::from("Cargo.lock"), PathBuf::from("Cargo.toml")];
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=knowledge");
    println!("cargo:rerun-if-changed=build.rs");
    all_files(Path::new("src"), &mut files)?;
    all_files(Path::new("knowledge"), &mut files)?;
    let mut files: Vec<_> = files
        .into_iter()
        .map(|file| (file.to_string_lossy().replace('\\', "/"), file))
        .collect();
    files.sort();
    // FNV-1a. Nobody gains from two readers with the same version, so it only
    // has to tell apart what isn't made to look alike.
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut labels = BTreeSet::new();
    let mut add = |bytes: &[u8]| {
        for byte in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    for (name, file) in &files {
        add(name.as_bytes());
        let bytes = fs::read(file)?;
        add(&bytes);
        if name.starts_with("src/crypto") && name.ends_with(".rs") {
            let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
            let tokens: TokenStream = text
                .parse()
                .map_err(|why| io::Error::other(format!("{name}: {why}")))?;
            labels_in(tokens, &mut labels);
        }
    }
    // Source URLs in this table look like compiled-in crate paths to the reader.
    let table = fs::read("knowledge/key-exchange-defaults.json")?;
    let out = std::env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR");
    fs::write(
        Path::new(&out).join("key-exchange-defaults.turned"),
        table.into_iter().map(|byte| !byte).collect::<Vec<_>>(),
    )?;
    println!("cargo:rustc-env=READER={hash:016x}");
    let mut table = String::from("&[\n");
    for label in labels {
        writeln!(table, "    {label:?},").expect("writing to a string");
    }
    table.push_str("]\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    fs::write(out.join("cache-labels.rs"), table)?;
    Ok(())
}

fn labels_in(tokens: TokenStream, labels: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            TokenTree::Group(group) => labels_in(group.stream(), labels),
            TokenTree::Literal(value) => {
                if let Ok(label) = syn::parse2::<syn::LitStr>(TokenTree::Literal(value).into()) {
                    labels.insert(label.value());
                }
            }
            _ => {}
        }
    }
}

fn all_files(folder: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            all_files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

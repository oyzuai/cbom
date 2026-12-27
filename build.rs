//! Makes the version of what reads artifacts out of its own source, so that an
//! answer that was kept is never taken for one of another reader. A number that
//! people raise is forgotten, and two changes at once raise it to the same.

use std::{fs, io, path::Path, path::PathBuf};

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
    let mut add = |bytes: &[u8]| {
        for byte in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    for (name, file) in &files {
        add(name.as_bytes());
        add(&fs::read(file)?);
    }
    // Source URLs in this table look like compiled-in crate paths to the reader.
    let table = fs::read("knowledge/key-exchange-defaults.json")?;
    let out = std::env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR");
    fs::write(
        Path::new(&out).join("key-exchange-defaults.turned"),
        table.into_iter().map(|byte| !byte).collect::<Vec<_>>(),
    )?;
    println!("cargo:rustc-env=READER={hash:016x}");
    Ok(())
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

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
    TOOL,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

struct Options {
    paths: Vec<PathBuf>,
    sarif: bool,
    output: Option<PathBuf>,
}

fn usage() -> String {
    format!(
        "Finds the cryptography inside built software.

Usage: {TOOL} scan [--format cyclonedx|sarif] [--output FILE] ARTIFACT...

An artifact is a program, library, package, container image archive or folder.
It is only read, never run. The answer goes to standard output, and what could
not be read is listed in it and on standard error."
    )
}

/// `None` asks for the usage.
fn options() -> Result<Option<Options>, String> {
    let mut options = Options {
        paths: Vec::new(),
        sarif: false,
        output: None,
    };
    let mut arguments = std::env::args_os().skip(1);
    match arguments.next() {
        Some(command) if command == "scan" => {}
        Some(asks) if asks == "--help" || asks == "-h" => return Ok(None),
        Some(version) if version == "--version" => {
            println!("{TOOL} {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some(other) => return Err(format!("{} is not a command", other.display())),
        None => return Err("say what to do".to_owned()),
    }
    let mut only_paths = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            _ if only_paths => options.paths.push(argument.into()),
            Some("--") => only_paths = true,
            Some("--help" | "-h") => return Ok(None),
            Some("--format") => {
                let format = arguments.next();
                options.sarif = match format.as_deref().and_then(|format| format.to_str()) {
                    Some("cyclonedx") => false,
                    Some("sarif") => true,
                    _ => return Err("--format takes cyclonedx or sarif".to_owned()),
                };
            }
            Some("--output" | "-o") => {
                let file = arguments.next().ok_or("--output takes a file name")?;
                options.output = Some(file.into());
            }
            Some(unknown) if unknown.starts_with('-') => {
                return Err(format!("{unknown} is not an option"));
            }
            _ => options.paths.push(argument.into()),
        }
    }
    if options.paths.is_empty() {
        return Err("name at least one artifact".to_owned());
    }
    Ok(Some(options))
}

fn main() -> ExitCode {
    match options() {
        Ok(None) => println!("{}", usage()),
        Ok(Some(options)) => {
            if let Err(error) = run(&options) {
                eprintln!("{TOOL}: {error}");
                return ExitCode::FAILURE;
            }
        }
        Err(error) => {
            eprintln!("{TOOL}: {error}\n\n{}", usage());
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

struct Scanned {
    name: String,
    sha256: Option<String>,
    answer: Value,
}

fn run(options: &Options) -> Result<(), String> {
    let mut scanned = Vec::new();
    for path in &options.paths {
        let failed = |error: io::Error| format!("{}: {error}", path.display());
        // A link that is asked for by name means what it leads to.
        let path = path.canonicalize().map_err(failed)?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = name.to_string_lossy().into_owned();
        let sha256 = digest(&path).map_err(failed)?;
        let mut detector = Cryptography::new([]);
        let answer = walk::artifact(&path, &name, &mut [&mut detector], Limits::default());
        summary(&name, &answer);
        scanned.push(Scanned {
            name,
            sha256,
            answer,
        });
    }
    let artifacts: Vec<_> = scanned
        .iter()
        .map(|scanned| Artifact {
            name: &scanned.name,
            sha256: scanned.sha256.as_deref(),
            answer: &scanned.answer,
        })
        .collect();
    let out = if options.sarif {
        sarif::log(&artifacts)
    } else {
        cyclonedx::bill(&artifacts)
    };
    let mut text = serde_json::to_vec_pretty(&out).map_err(|error| error.to_string())?;
    text.push(b'\n');
    match &options.output {
        Some(file) => {
            std::fs::write(file, text).map_err(|error| format!("{}: {error}", file.display()))
        }
        None => io::stdout()
            .write_all(&text)
            .map_err(|error| error.to_string()),
    }
}

fn digest(path: &Path) -> io::Result<Option<String>> {
    if path.is_dir() {
        return Ok(None);
    }
    let mut hasher = Sha256::new();
    let mut file = File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let count = io::Read::read(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    Ok(Some(
        digest.iter().map(|byte| format!("{byte:02x}")).collect(),
    ))
}

fn summary(name: &str, answer: &Value) {
    let record = &answer["detectors"][0];
    let findings = answer["findings"]["cryptography"].as_array();
    let state = match record["state"].as_str() {
        Some("covered") => "read completely",
        Some("partial") => "read in part",
        _ => "NOT READ, so finding nothing here means nothing",
    };
    eprintln!("{name}: {state}, {} findings", findings.map_or(0, Vec::len));
    for part in record["parts"].as_array().into_iter().flatten() {
        eprintln!("  not read: {}", part.as_str().unwrap_or_default());
    }
}

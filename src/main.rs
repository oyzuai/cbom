use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    join, printable, sarif,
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
    source: Option<PathBuf>,
    sarif: bool,
    output: Option<PathBuf>,
}

fn usage() -> String {
    format!(
        "Finds the cryptography inside built software.

Usage: {TOOL} scan [--source FOLDER] [--format cyclonedx|sarif] [--output FILE] ARTIFACT...

An artifact is a program, library, package, container image archive or folder.
It is only read, never run. With --source, each find also says whether it is in
the checkout that the artifact was built from, and what is in the source and
doesn't ship. The answer goes to standard output, and what could
not be read is listed in it and on standard error. Having read nothing is an
answer too and not a failure, so the program ends with 0 then as well."
    )
}

/// `None` asks for the usage.
fn options() -> Result<Option<Options>, String> {
    let mut options = Options {
        paths: Vec::new(),
        source: None,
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
            Some("--source") => {
                let folder = arguments.next().ok_or("--source takes a folder")?;
                options.source = Some(folder.into());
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
                eprintln!("{TOOL}: {}", printable(&error));
                return ExitCode::FAILURE;
            }
        }
        Err(error) => {
            eprintln!("{TOOL}: {}\n\n{}", printable(&error), usage());
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

struct Scanned {
    is_source: bool,
    name: String,
    sha256: Option<String>,
    answer: Value,
}

fn run(options: &Options) -> Result<(), String> {
    // A file that breaks a detector is reported as not read, like any other.
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let scanned = scan(options);
    std::panic::set_hook(usual);
    let scanned = scanned?;
    let artifacts: Vec<_> = scanned
        .iter()
        .map(|scanned| Artifact {
            name: &scanned.name,
            sha256: scanned.sha256.as_deref(),
            answer: &scanned.answer,
            is_source: scanned.is_source,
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

fn scan(options: &Options) -> Result<Vec<Scanned>, String> {
    let mut scanned: Vec<Scanned> = Vec::new();
    let paths = options.paths.iter().map(|path| (path, false));
    let source = options.source.iter().map(|path| (path, true));
    for (path, is_source) in source.chain(paths) {
        let failed = |error: io::Error| format!("{}: {error}", path.display());
        // A link that is asked for by name means what it leads to.
        let path = path.canonicalize().map_err(failed)?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = name.to_string_lossy().into_owned();
        let state = |path: &Path| {
            let about = path.metadata()?;
            Ok((about.len(), about.modified()?))
        };
        let before = state(&path).map_err(failed)?;
        let sha256 = digest(&path).map_err(failed)?;
        let mut detector = match is_source {
            true => Cryptography::of_source([]),
            false => Cryptography::new([]),
        };
        if options.source.is_some() {
            detector = detector.naming_all();
        }
        let answer = walk::artifact(&path, &name, &mut [&mut detector], Limits::default());
        // The digest has to be that of the bytes the answer is about.
        if state(&path).map_err(failed)? != before {
            return Err(format!("{}: changed while it was read", path.display()));
        }
        summary(&name, &answer);
        scanned.push(Scanned {
            is_source,
            name,
            sha256,
            answer,
        });
    }
    if let Some((source, built)) = scanned.split_first_mut().filter(|(one, _)| one.is_source) {
        let mut artifacts: Vec<_> = built
            .iter_mut()
            .map(|one| (one.name.clone(), &mut one.answer))
            .collect();
        join::join(&mut source.answer, &mut artifacts);
    }
    Ok(scanned)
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
    let count = findings.map_or(0, Vec::len);
    eprintln!("{}: {state}, {count} findings", printable(name));
    if let Some(reason) = record["reason"].as_str() {
        eprintln!("  note: {}", printable(reason));
    }
    for part in record["parts"].as_array().into_iter().flatten() {
        eprintln!(
            "  not read: {}",
            printable(part.as_str().unwrap_or_default())
        );
    }
}

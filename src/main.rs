use oyzu_cbom::{
    compare,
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
    diff: bool,
    paths: Vec<PathBuf>,
    source: Option<PathBuf>,
    baseline: Option<PathBuf>,
    format: Option<Format>,
    output: Option<PathBuf>,
}

#[derive(Clone, Copy)]
enum Format {
    CycloneDx,
    Sarif,
    Text,
    Json,
    Markdown,
}

fn usage() -> String {
    format!(
        "Finds the cryptography inside built software.

Usage: {TOOL} scan [--source FOLDER] [--baseline OLD] [--format FORMAT] [--output FILE] [ARTIFACT...]
       {TOOL} diff OLD NEW [--format text|json|markdown|sarif] [--output FILE]

Scan writes cyclonedx or sarif. With --baseline it can also write a comparison
as text, json or markdown. Diff reads CycloneDX JSON and defaults to text.

An artifact is a program, library, package, container image archive or folder.
It is only read, never run. With --source, each find also says whether it is in
the checkout that the artifact was built from, and what is in the source and
doesn't ship. Without an artifact, the source is read by itself. The answer goes
to standard output, and what could not be read is listed in it and on standard
error. Having read nothing is an answer too and not a failure, so the program
ends with 0 then as well."
    )
}

/// `None` asks for the usage.
fn options() -> Result<Option<Options>, String> {
    let mut arguments = std::env::args_os().skip(1);
    let diff = match arguments.next() {
        Some(command) if command == "scan" => false,
        Some(command) if command == "diff" => true,
        Some(asks) if asks == "--help" || asks == "-h" => return Ok(None),
        Some(version) if version == "--version" => {
            println!("{TOOL} {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some(other) => return Err(format!("{} is not a command", other.display())),
        None => return Err("say what to do".to_owned()),
    };
    let mut options = Options {
        diff,
        paths: Vec::new(),
        source: None,
        baseline: None,
        format: None,
        output: None,
    };
    let mut only_paths = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            _ if only_paths => options.paths.push(argument.into()),
            Some("--") => only_paths = true,
            Some("--help" | "-h") => return Ok(None),
            Some("--format") => {
                let format = arguments.next();
                options.format = Some(match format.as_deref().and_then(|format| format.to_str()) {
                    Some("cyclonedx") if !diff => Format::CycloneDx,
                    Some("sarif") => Format::Sarif,
                    Some("text") => Format::Text,
                    Some("json") => Format::Json,
                    Some("markdown") => Format::Markdown,
                    _ => return Err("unknown output format".to_owned()),
                });
            }
            Some("--output" | "-o") => {
                let file = arguments.next().ok_or("--output takes a file name")?;
                options.output = Some(file.into());
            }
            Some("--source") if !diff => {
                let folder = arguments.next().ok_or("--source takes a folder")?;
                options.source = Some(folder.into());
            }
            Some("--baseline") if !diff => {
                let file = arguments
                    .next()
                    .ok_or("--baseline takes a CycloneDX file")?;
                options.baseline = Some(file.into());
            }
            Some(unknown) if unknown.starts_with('-') => {
                return Err(format!("{unknown} is not an option"));
            }
            _ => options.paths.push(argument.into()),
        }
    }
    if diff && options.paths.len() != 2 {
        return Err("diff takes two CycloneDX files, OLD and NEW".to_owned());
    }
    if !diff && options.paths.is_empty() && options.source.is_none() {
        return Err("name at least one artifact, or --source with a folder".to_owned());
    }
    if !diff
        && options.baseline.is_none()
        && matches!(
            options.format,
            Some(Format::Text | Format::Json | Format::Markdown)
        )
    {
        return Err("this scan format requires --baseline".to_owned());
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
    /// Where it is from the folder that the command is run in, if it is in there.
    path: Option<String>,
    sha256: Option<String>,
    answer: Value,
}

fn run(options: &Options) -> Result<(), String> {
    let read =
        |path: &Path| compare::read(path).map_err(|error| format!("{}: {error}", path.display()));
    if options.diff {
        let old = read(&options.paths[0])?;
        let new = read(&options.paths[1])?;
        let report = compare::compare(&old, &new)?;
        let out = match options.format.unwrap_or(Format::Text) {
            Format::Sarif => json_bytes(&sarif::diff(&report))?,
            Format::CycloneDx | Format::Json => json_bytes(&report.json())?,
            Format::Text => report.text(false).into_bytes(),
            Format::Markdown => report.text(true).into_bytes(),
        };
        return write(options, &out);
    }
    let baseline = options.baseline.as_deref().map(read).transpose()?;
    if baseline
        .as_ref()
        .is_some_and(|bill| !compare::is_native(bill))
    {
        return Err("--baseline requires a CycloneDX scan written by oyzu-cbom".to_owned());
    }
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
    let format = options.format.unwrap_or(Format::CycloneDx);
    let mut bill = if baseline.is_some() || matches!(format, Format::CycloneDx) {
        cyclonedx::bill(&artifacts)
    } else {
        Value::Null
    };
    let report = baseline
        .as_ref()
        .map(|old| compare::compare(old, &bill))
        .transpose()?;
    if let Some(report) = &report {
        for warning in &report.warnings {
            eprintln!("Cannot fully compare: {}", printable(warning));
        }
        for scan in &scanned {
            summary(&scan.name, &scan.answer);
        }
    }
    let out = match format {
        Format::CycloneDx => {
            if let Some(report) = report {
                report.annotate(&mut bill);
            }
            json_bytes(&bill)?
        }
        Format::Sarif => {
            let paths = scanned.iter().map(|scanned| scanned.path.as_deref());
            let paths = artifacts.iter().zip(paths).collect::<Vec<_>>();
            json_bytes(&sarif::log_with_baseline(&paths, report.as_ref()))?
        }
        Format::Json => json_bytes(&report.ok_or("this scan format requires --baseline")?.json())?,
        Format::Text | Format::Markdown => report
            .ok_or("this scan format requires --baseline")?
            .text(matches!(format, Format::Markdown))
            .into_bytes(),
    };
    write(options, &out)
}

fn json_bytes(out: &Value) -> Result<Vec<u8>, String> {
    let mut text = serde_json::to_vec_pretty(out).map_err(|error| error.to_string())?;
    text.push(b'\n');
    Ok(text)
}

fn write(options: &Options, text: &[u8]) -> Result<(), String> {
    match &options.output {
        Some(file) => {
            std::fs::write(file, text).map_err(|error| format!("{}: {error}", file.display()))
        }
        None => io::stdout()
            .write_all(text)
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
        let state = |path: &Path| walk::state(&path.metadata()?);
        let before = state(&path).map_err(failed)?;
        let sha256 = digest(&path).map_err(failed)?;
        let mut detector = match is_source {
            true => Cryptography::of_source([]),
            false => Cryptography::new([]),
        };
        let track = options.baseline.is_some() || !matches!(options.format, Some(Format::Sarif));
        if track {
            detector = detector.tracking_paths();
        }
        if options.source.is_some() {
            detector = detector.naming_all();
        }
        let mut answer = walk::artifact(&path, &name, &mut [&mut detector], Limits::default());
        if track {
            answer["read_paths"] = detector.read_paths();
        }
        // The digest has to be that of the bytes the answer is about.
        if state(&path).map_err(failed)? != before {
            return Err(format!("{}: changed while it was read", path.display()));
        }
        if options.baseline.is_none() {
            summary(&name, &answer);
        }
        scanned.push(Scanned {
            is_source,
            path: from_here(&path),
            name,
            sha256,
            answer,
        });
    }
    if let Some((source, built)) = scanned
        .split_first_mut()
        .filter(|(one, built)| one.is_source && !built.is_empty())
    {
        let mut artifacts: Vec<_> = built
            .iter_mut()
            .map(|one| (one.name.clone(), &mut one.answer))
            .collect();
        join::join(&mut source.answer, &mut artifacts);
    }
    Ok(scanned)
}

/// With slashes on every system.
fn from_here(path: &Path) -> Option<String> {
    let here = std::env::current_dir().ok()?.canonicalize().ok()?;
    let inner = path.strip_prefix(here).ok()?;
    let parts: Option<Vec<_>> = inner.iter().map(|part| part.to_str()).collect();
    Some(parts?.join("/"))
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

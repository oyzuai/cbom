use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    join, path_text, printable,
    rules::{Date, Rules},
    sarif, terminal_name, text,
    walk::{self, Limits},
    TOOL,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

struct Options {
    check: bool,
    rules: Option<PathBuf>,
    show: Option<PathBuf>,
    as_of: Option<Date>,
    date_from_today: bool,
    strict: bool,
    paths: Vec<PathBuf>,
    source: Option<PathBuf>,
    kept: Option<PathBuf>,
    format: Option<Format>,
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    CycloneDx,
    Sarif,
    Text,
    Json,
}

fn usage() -> String {
    format!(
        "Finds the cryptography inside built software.

Usage: {TOOL} scan [--source FOLDER] [--kept FOLDER] [--rules RULES [--strict] [--as-of YYYY-MM-DD]]
                    [--format cyclonedx|sarif|text|json] [--output FILE] [ARTIFACT...]
       {TOOL} check CBOM --rules RULES [--strict] [--as-of YYYY-MM-DD] [--format text|json]
       {TOOL} check --show NAME

An artifact is a program, library, package, container image archive or folder.
It is only read, never run. With --source, each find also says whether it is in
the checkout that the artifact was built from, and what is in the source and
doesn't ship. Without an artifact, the source is read by itself. With no format
or output file specified, a terminal gets text and redirected output gets
CycloneDX. With a document format, unread parts also go to standard error.
Without rules, a completed scan exits with 0 even when nothing could be read.

--rules takes broken-today, nist-ir-8547, or a rules file.
check --show NAME prints a built-in set in rules-file format.
--as-of sets the evaluation date. Use YYYY-MM-DD or today (UTC). Without
it the rules use a fixed baseline. Exit 3 means a rule was broken.
--strict also exits 4 for unknown answers on rules in force or unread parts.
With rules, --format json writes the rules report.

--kept FOLDER reuses results from image layers. Share the folder only with
people and jobs whose results you trust. The scanner treats damaged entries as
misses and checks ownership and permissions on Unix. On Windows, use a folder
in your own profile because ownership isn't checked. Clean up entries yourself."
    )
}

/// `None` asks for the usage.
fn options() -> Result<Option<Options>, String> {
    let mut options = Options {
        check: false,
        rules: None,
        show: None,
        as_of: None,
        date_from_today: false,
        strict: false,
        paths: Vec::new(),
        source: None,
        kept: None,
        format: None,
        output: None,
    };
    let mut arguments = std::env::args_os().skip(1);
    match arguments.next() {
        Some(command) if command == "scan" => {}
        Some(command) if command == "check" => options.check = true,
        Some(asks) if asks == "--help" || asks == "-h" => return Ok(None),
        Some(version) if version == "--version" => {
            println!("{TOOL} {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some(other) => return Err(format!("{} is not a command", other.to_string_lossy())),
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
                options.format = Some(match format.as_deref().and_then(|format| format.to_str()) {
                    Some("cyclonedx") => Format::CycloneDx,
                    Some("sarif") => Format::Sarif,
                    Some("text") => Format::Text,
                    Some("json") => Format::Json,
                    _ => return Err("--format takes cyclonedx, sarif, text, or json".to_owned()),
                });
            }
            Some("--rules") => {
                if options.rules.is_some() {
                    return Err("give --rules once".to_owned());
                }
                let rules = arguments.next().ok_or("--rules takes a set name or file")?;
                options.rules = Some(rules.into());
            }
            Some("--show") => {
                if options.show.is_some() {
                    return Err("give --show once".to_owned());
                }
                let set = arguments.next().ok_or("--show takes a built-in set name")?;
                options.show = Some(set.into());
            }
            Some("--as-of") => {
                if options.as_of.is_some() {
                    return Err("give --as-of once".to_owned());
                }
                let date = arguments.next();
                let date = date
                    .as_deref()
                    .and_then(|date| date.to_str())
                    .ok_or("--as-of takes a date in YYYY-MM-DD form")?;
                options.date_from_today = date == "today";
                options.as_of = Some(if options.date_from_today {
                    Date::today().map_err(|error| format!("--as-of: {error}"))?
                } else {
                    date.parse().map_err(|error| format!("--as-of: {error}"))?
                });
            }
            Some("--strict") => options.strict = true,
            Some("--output" | "-o") => {
                let file = arguments.next().ok_or("--output takes a file name")?;
                options.output = Some(file.into());
            }
            Some("--source") => {
                let folder = arguments.next().ok_or("--source takes a folder")?;
                options.source = Some(folder.into());
            }
            Some("--kept") => {
                let folder = arguments.next().ok_or("--kept takes a folder name")?;
                options.kept = Some(folder.into());
            }
            Some(unknown) if unknown.starts_with('-') => {
                return Err(format!("{unknown} is not an option"));
            }
            _ => options.paths.push(argument.into()),
        }
    }
    if options.show.is_some() {
        if !options.check
            || !options.paths.is_empty()
            || options.rules.is_some()
            || options.as_of.is_some()
            || options.strict
            || options.source.is_some()
            || options.kept.is_some()
            || options.output.is_some()
            || options.format.is_some()
        {
            return Err("use check --show NAME on its own".to_owned());
        }
        return Ok(Some(options));
    }
    if options.as_of.is_some() && options.rules.is_none() {
        return Err("--as-of requires --rules".to_owned());
    }
    if options.check {
        if options.paths.len() != 1
            || options.rules.is_none()
            || options.source.is_some()
            || options.kept.is_some()
            || options.output.is_some()
            || matches!(options.format, Some(Format::CycloneDx | Format::Sarif))
        {
            return Err(
                "check takes one CBOM, --rules, and optionally --strict, --as-of, and --format text|json"
                    .to_owned(),
            );
        }
    } else if options.paths.is_empty() && options.source.is_none() {
        return Err("name at least one artifact, or --source with a folder".to_owned());
    }
    if options.rules.is_none() && (options.strict || options.format == Some(Format::Json)) {
        return Err("--strict and --format json require --rules".to_owned());
    }
    Ok(Some(options))
}

fn main() -> ExitCode {
    match options() {
        Ok(None) => println!("{}", usage()),
        Ok(Some(options)) => match run(&options) {
            Ok(status) => return ExitCode::from(status),
            Err(error) => {
                eprintln!("{TOOL}: {}", printable(&error));
                return ExitCode::FAILURE;
            }
        },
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
    answer: Value,
    reused: usize,
}

fn run(options: &Options) -> Result<u8, String> {
    let mut stdout = io::stdout();
    if let Some(name) = &options.show {
        let bytes = Rules::show(name)?;
        stdout
            .write_all(&bytes)
            .map_err(|error| error.to_string())?;
        return Ok(0);
    }
    let rules = options
        .rules
        .as_deref()
        .map(Rules::load)
        .transpose()?
        .map(|rules| match options.as_of {
            Some(date) if options.date_from_today => rules.as_of_today(date),
            date => rules.as_of(date),
        });
    if options.check {
        let rules = rules.as_ref().ok_or("check requires --rules")?;
        let report = rules.check(&options.paths[0], options.strict)?;
        let bytes = if options.format == Some(Format::Json) {
            json_bytes(&report)?
        } else {
            report.text().into_bytes()
        };
        stdout
            .write_all(&bytes)
            .map_err(|error| error.to_string())?;
        return Ok(report.status());
    }
    let terminal = options.output.is_none() && stdout.is_terminal();
    let format = options.format.unwrap_or(if terminal {
        Format::Text
    } else {
        Format::CycloneDx
    });
    // A file that breaks a detector is reported as not read, like any other.
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let scanned = scan(options, format);
    std::panic::set_hook(usual);
    let scanned = scanned?;
    let artifacts: Vec<_> = scanned
        .iter()
        .map(|scanned| Artifact {
            name: &scanned.name,
            sha256: scanned.answer["artifact_sha256"].as_str(),
            answer: &scanned.answer,
            is_source: scanned.is_source,
        })
        .collect();
    let reused: usize = scanned.iter().map(|artifact| artifact.reused).sum();
    let cbom = (format == Format::CycloneDx).then(|| bill_with_reuse(&artifacts, reused));
    let report = rules
        .as_ref()
        .map(|rules| match &cbom {
            Some(document) => rules.check_document(document, options.strict),
            None if format == Format::Sarif => rules.scan_for_sarif(&artifacts, options.strict),
            None => rules.scan(&artifacts, options.strict),
        })
        .transpose()?;
    let status = report.as_ref().map_or(0, |report| report.status());
    if let Some(report) = report.as_ref().filter(|_| format != Format::Json) {
        eprint!("{}", report.text());
        if format != Format::Text {
            for artifact in &scanned {
                summary(&artifact.name, &artifact.answer);
            }
        }
    }
    if reused != 0 {
        eprintln!("{TOOL}: reused {reused} image layers from --kept");
    }
    let bytes = match format {
        Format::Json => json_bytes(report.as_ref().ok_or("--format json requires --rules")?)?,
        Format::Text => {
            // Windows consoles do not all interpret ANSI styling.
            let colour = terminal
                && !cfg!(windows)
                && std::env::var_os("NO_COLOR").is_none()
                && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
            text::report(&artifacts, colour).into_bytes()
        }
        Format::CycloneDx => cyclonedx::encode(&cbom.expect("the CycloneDX bill was built"))?,
        Format::Sarif => {
            let paths = scanned.iter().map(|scanned| scanned.path.as_deref());
            let mut document = sarif::log_with_rules(
                &artifacts.iter().zip(paths).collect::<Vec<_>>(),
                report.as_ref(),
            );
            if let Some(report) = &report {
                document["properties"]["oyzu-cbom:rules"] =
                    serde_json::to_value(report).map_err(|error| error.to_string())?;
            }
            if reused != 0 {
                document["properties"]["oyzu-cbom:kept-layers"] = json!(reused);
                #[cfg(windows)]
                {
                    document["properties"]["oyzu-cbom:kept-ownership"] = json!("unchecked");
                }
            }
            json_bytes(&document)?
        }
    };
    match &options.output {
        Some(file) => {
            std::fs::write(file, bytes).map_err(|error| format!("{}: {error}", path_text(file)))
        }
        None => stdout.write_all(&bytes).map_err(|error| error.to_string()),
    }?;
    Ok(status)
}

fn bill_with_reuse(artifacts: &[Artifact<'_>], reused: usize) -> Value {
    let mut document = cyclonedx::bill(artifacts);
    if reused != 0 {
        let properties =
            vec![json!({"name": "oyzu-cbom:kept-layers", "value": reused.to_string()})];
        #[cfg(windows)]
        let properties = {
            let mut properties = properties;
            properties.push(json!({"name": "oyzu-cbom:kept-ownership", "value": "unchecked"}));
            properties
        };
        document["properties"] = json!(properties);
    }
    document
}

fn json_bytes(value: &impl serde::Serialize) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn scan(options: &Options, format: Format) -> Result<Vec<Scanned>, String> {
    let mut scanned: Vec<Scanned> = Vec::new();
    let cache = options.kept.as_deref().and_then(walk::LayerCache::open);
    let paths = options.paths.iter().map(|path| (path, false));
    let source = options.source.iter().map(|path| (path, true));
    for (path, is_source) in source.chain(paths) {
        let failed = |error: io::Error| format!("{}: {error}", path_text(path));
        // A link that is asked for by name means what it leads to.
        let path = path.canonicalize().map_err(failed)?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = path_text(Path::new(name));
        let state = |path: &Path| walk::state(&path.metadata()?);
        let before = state(&path).map_err(failed)?;
        let mut detector = match is_source {
            true => Cryptography::of_source([]),
            false => Cryptography::new([]),
        };
        if options.source.is_some() {
            detector = detector.naming_all();
        }
        if format == Format::Text {
            detector = detector.shortening_coverage_paths();
        }
        let (mut answer, reused) = if is_source {
            (
                walk::artifact(&path, &name, &mut [&mut detector], Limits::default()),
                0,
            )
        } else {
            walk::artifact_kept(
                &path,
                &name,
                &mut detector,
                Limits::default(),
                cache.as_ref(),
            )
        };
        if answer["artifact_sha256"].is_null() && !path.is_dir() && !holds_a_key(&answer) {
            answer["artifact_sha256"] = json!(digest(&path).map_err(failed)?);
        }
        // The digest has to be that of the bytes the answer is about.
        if state(&path).map_err(failed)? != before {
            return Err(format!("{}: changed while it was read", path_text(&path)));
        }
        if format == Format::Text {
            answer["detectors"][0]["notes"] = detector.coverage_notes().into();
        } else if options.rules.is_none() || format == Format::Json {
            summary(&name, &answer);
        }
        scanned.push(Scanned {
            is_source,
            path: from_here(&path),
            name,
            answer,
            reused,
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
    match path.strip_prefix(here) {
        Ok(inner) => Some(path_text(inner)),
        Err(_) if path.file_name().is_none() && path.is_absolute() => Some(path_text(path)),
        Err(_) => None,
    }
}

/// Whether a file has a key that must stay secret, or could have one.
fn holds_a_key(answer: &Value) -> bool {
    let record = &answer["detectors"][0];
    let findings = answer["findings"]["cryptography"].as_array();
    let parts = record["parts"].as_array();
    !matches!(record["state"].as_str(), Some("covered" | "partial"))
        || findings
            .into_iter()
            .flatten()
            .any(|one| one["kind"] == "key" && one["type"] != "public-key")
        || parts
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|part| {
                ["key", "KEY", "too much", "too large", "past the limit"]
                    .iter()
                    .any(|word| part.contains(word))
            })
}

fn digest(path: &Path) -> io::Result<String> {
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
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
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
    eprintln!("{}: {state}, {count} findings", terminal_name(name));
    if let Some(reason) = record["reason"].as_str() {
        eprintln!("  note: {}", terminal_name(reason));
    }
    for part in record["parts"].as_array().into_iter().flatten() {
        eprintln!(
            "  not read: {}",
            terminal_name(part.as_str().unwrap_or_default())
        );
    }
}

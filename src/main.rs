use oyzu_cbom::{
    compare,
    crypto::{Cryptography, Symbols},
    cyclonedx::{self, encode as json_bytes, Artifact},
    html, join, path_text, printable,
    rules::{Date, Rules},
    sarif, table, terminal_name, text,
    walk::{self, Limits},
    TOOL,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, IsTerminal, Seek, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

struct Options {
    validate: bool,
    diff: bool,
    check: bool,
    rules: Option<PathBuf>,
    show: Option<PathBuf>,
    as_of: Option<Result<Date, String>>,
    date_from_today: bool,
    strict: bool,
    paths: Vec<PathBuf>,
    source: Option<PathBuf>,
    kept: Option<PathBuf>,
    baseline: Option<PathBuf>,
    format: Option<Format>,
    json_offset: Option<usize>,
    version_16: Option<bool>,
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    CycloneDx,
    Html,
    Csv,
    Sarif,
    Reports,
    Text,
    Json,
    Markdown,
}

fn usage() -> String {
    format!(
        "Finds the cryptography inside built software.

Usage: {TOOL} scan [--source FOLDER] [--kept FOLDER] [--baseline OLD] [--format FORMAT] [--spec-version 1.6|1.7] [--output FILE] [ARTIFACT...]
       {TOOL} merge FILE... [--output FILE]
       {TOOL} scan --rules RULES [--strict] [--as-of DATE] [--format FORMAT] [ARTIFACT...]
       {TOOL} scan --format reports --output NEW_FOLDER [--rules RULES [--as-of DATE]] [ARTIFACT...]
       {TOOL} check CBOM --rules RULES [--strict] [--as-of DATE] [--format text|json]
       {TOOL} check --show NAME
       {TOOL} validate FILE [--format text|json]
       {TOOL} diff OLD NEW [--format text|json|markdown|sarif] [--output FILE]

Validate checks CycloneDX 1.6 or 1.7 JSON offline and exits 1 on errors.
Scan writes cyclonedx, csv, html, markdown, sarif or text. With --baseline it can
also write json. JSON, Markdown and text then show changes. Diff compares two
CycloneDX files and writes text if no format is given.
The reports format writes cbom.cdx.json and cbom.sarif in a new output folder.

An artifact is a program, library, package, container image archive or folder.
It is only read, never run. With --source, each find also says whether it is in
the checkout that the artifact was built from, and what is in the source and
doesn't ship. Without an artifact, the source is read by itself. With no format
or output file specified, a terminal gets text and redirected output gets
CycloneDX. With a document format, unread parts also go to standard error.
Having read nothing is an answer too, so the program ends with 0 then as well.

--rules takes broken-today, nist-ir-8547, or a rules file.
check --show NAME prints a built-in set in rules-file format.
--as-of sets the evaluation date. Use YYYY-MM-DD or today (UTC). Without
it the rules use a fixed baseline. Exit 3 means a rule was broken.
--strict also exits 4 for unknown answers on rules in force or unread parts.
With rules, --format json writes the rules report.
For a plain scan, --format json writes at most 16 KiB. If next is a number,
repeat the same scan with --json-offset NUMBER to read the next records.

--kept FOLDER reuses results from image layers. Share the folder only with
people and jobs whose results you trust. The scanner treats damaged entries as
misses and checks ownership and permissions on Unix. On Windows, use a folder
in your own profile because ownership isn't checked. Clean up entries yourself."
    )
}

/// `None` asks for the usage.
fn options() -> Result<Option<Options>, String> {
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next();
    let validate = command.as_deref().is_some_and(|c| c == "validate");
    let (diff, check) = match command {
        Some(command) if command == "scan" || validate => (false, false),
        Some(command) if command == "diff" => (true, false),
        Some(command) if command == "check" => (false, true),
        Some(asks) if asks == "--help" || asks == "-h" => return Ok(None),
        Some(version) if version == "--version" => {
            println!("{TOOL} {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some(other) => return Err(format!("{} is not a command", other.to_string_lossy())),
        None => return Err("say what to do".to_owned()),
    };
    let mut options = Options {
        validate,
        diff,
        check,
        rules: None,
        show: None,
        as_of: None,
        date_from_today: false,
        strict: false,
        paths: Vec::new(),
        source: None,
        kept: None,
        baseline: None,
        format: None,
        json_offset: None,
        version_16: None,
        output: None,
    };
    let mut only_paths = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            _ if only_paths => options.paths.push(argument.into()),
            Some("--") => only_paths = true,
            Some("--help" | "-h") => return Ok(None),
            Some("--spec-version") if !diff && !check => {
                options.version_16 =
                    Some(match arguments.next().as_deref().and_then(|s| s.to_str()) {
                        Some("1.6") => true,
                        Some("1.7") => false,
                        _ => return Err("--spec-version takes 1.6 or 1.7".to_owned()),
                    });
            }
            Some("--json-offset") if !diff && !check && !validate => {
                options.json_offset = Some(
                    arguments
                        .next()
                        .and_then(|arg| arg.to_str()?.parse().ok())
                        .ok_or("--json-offset takes a nonnegative integer")?,
                );
            }
            Some("--format") => {
                let format = arguments.next();
                options.format = Some(match format.as_deref().and_then(|format| format.to_str()) {
                    Some("cyclonedx") if !diff => Format::CycloneDx,
                    Some("csv") if !diff && !check => Format::Csv,
                    Some("html") if !diff && !check => Format::Html,
                    Some("sarif") => Format::Sarif,
                    Some("reports") if !diff && !check => Format::Reports,
                    Some("text") => Format::Text,
                    Some("json") => Format::Json,
                    Some("markdown") => Format::Markdown,
                    _ if diff => {
                        return Err("--format takes text, json, markdown, or sarif".to_owned())
                    }
                    _ => {
                        return Err(
                            "--format takes cyclonedx, csv, html, markdown, sarif, text, reports or json"
                                .to_owned(),
                        )
                    }
                });
            }
            Some("--rules") if !diff => {
                if options.rules.is_some() {
                    return Err("give --rules once".to_owned());
                }
                let rules = arguments.next().ok_or("--rules takes a set name or file")?;
                options.rules = Some(rules.into());
            }
            Some("--show") if check => {
                if options.show.is_some() {
                    return Err("give --show once".to_owned());
                }
                let set = arguments.next().ok_or("--show takes a built-in set name")?;
                options.show = Some(set.into());
            }
            Some("--as-of") if !diff => {
                if options.as_of.is_some() {
                    return Err("give --as-of once".to_owned());
                }
                let date = arguments.next();
                let date = date
                    .as_deref()
                    .and_then(|date| date.to_str())
                    .ok_or("--as-of takes a date in YYYY-MM-DD form")?;
                options.date_from_today = date == "today";
                let date = if options.date_from_today {
                    Date::today()
                } else {
                    date.parse()
                };
                options.as_of = Some(date.map_err(|error| format!("--as-of: {error}")));
            }
            Some("--strict") if !diff => options.strict = true,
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
            Some("--kept") if !diff => {
                let folder = arguments.next().ok_or("--kept takes a folder name")?;
                options.kept = Some(folder.into());
            }
            Some(unknown) if unknown.starts_with('-') => {
                return Err(format!("{unknown} is not an option"));
            }
            _ => options.paths.push(argument.into()),
        }
    }
    if validate {
        if options.paths.len() != 1
            || options.rules.is_some()
            || options.as_of.is_some()
            || options.strict
            || options.source.is_some()
            || options.kept.is_some()
            || options.baseline.is_some()
            || options.output.is_some()
            || options.version_16.is_some()
            || !matches!(options.format, None | Some(Format::Text | Format::Json))
        {
            return Err("validate takes one file and optionally --format text|json".to_string());
        }
        return Ok(Some(options));
    }
    if let Some(Err(error)) = options
        .as_of
        .as_ref()
        .filter(|_| options.format != Some(Format::Reports))
    {
        return Err(error.clone());
    }
    if options.show.is_some() {
        if !options.check
            || !options.paths.is_empty()
            || options.rules.is_some()
            || options.as_of.is_some()
            || options.strict
            || options.source.is_some()
            || options.kept.is_some()
            || options.baseline.is_some()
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
    if check {
        if options.paths.len() != 1
            || options.rules.is_none()
            || options.source.is_some()
            || options.kept.is_some()
            || options.baseline.is_some()
            || options.output.is_some()
            || matches!(
                options.format,
                Some(Format::CycloneDx | Format::Sarif | Format::Markdown)
            )
        {
            return Err(
                "check takes one CBOM, --rules, and optionally --strict, --as-of, and --format text|json"
                    .to_owned(),
            );
        }
        return Ok(Some(options));
    }
    if options.baseline.is_some() && matches!(options.format, Some(Format::Csv | Format::Html)) {
        return Err("CSV and HTML need a scan without --baseline".into());
    }
    if options.rules.is_some() && options.baseline.is_some() {
        return Err("--rules and --baseline select different reports".to_owned());
    }
    if options.strict && options.rules.is_none() {
        return Err("--strict requires --rules".to_owned());
    }
    if options.format == Some(Format::Reports)
        && (options.output.is_none() || options.baseline.is_some())
    {
        return Err("--format reports requires --output with a new folder".to_owned());
    }
    if diff && options.paths.len() != 2 {
        return Err("diff takes two CycloneDX files, OLD and NEW".to_owned());
    }
    if options.json_offset.is_some()
        && (options.format != Some(Format::Json)
            || options.baseline.is_some()
            || options.rules.is_some())
    {
        return Err(
            "--json-offset requires scan --format json without --baseline or --rules".to_owned(),
        );
    }
    if options.version_16.is_some() {
        match options.format {
            None => options.format = Some(Format::CycloneDx),
            Some(Format::CycloneDx | Format::Reports) => {}
            _ => return Err("--spec-version applies to cyclonedx and reports".to_owned()),
        }
    }
    if options.paths.is_empty() && options.source.is_none() {
        return Err("name at least one artifact, or --source with a folder".to_owned());
    }
    Ok(Some(options))
}

fn merge_files() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let mut paths = Vec::new();
    let mut output = None;
    while let Some(arg) = args.next() {
        if arg == "--output" && output.is_none() {
            output = Some(PathBuf::from(args.next().ok_or("--output needs a file")?));
        } else if arg.to_string_lossy().starts_with('-') {
            return Err("merge takes CycloneDX files and optionally --output FILE".into());
        } else {
            paths.push(PathBuf::from(arg));
        }
    }
    let bytes = json_bytes(&oyzu_cbom::merge::files(&paths)?)?;
    match output {
        Some(file) => write_file(&file, &bytes),
        None => io::stdout()
            .write_all(&bytes)
            .map_err(|error| error.to_string()),
    }
}

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "merge") {
        return match merge_files() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{TOOL}: {}", printable(&error));
                ExitCode::FAILURE
            }
        };
    }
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
    if options.validate {
        let result = oyzu_cbom::validate::check(&options.paths[0]);
        let ok = result["valid"] == true;
        if options.format == Some(Format::Json) {
            println!("{result}");
        } else if ok {
            println!(
                "Valid CycloneDX {} JSON",
                result["specVersion"].as_str().unwrap_or_default()
            );
        } else if let Some(errors) = result["errors"].as_array() {
            for error in errors {
                println!(
                    "{}: {}",
                    terminal_name(error["path"].as_str().unwrap_or_default()),
                    printable(error["message"].as_str().unwrap_or_default())
                );
            }
        }
        return Ok(u8::from(!ok));
    }
    let read =
        |path: &Path| compare::read(path).map_err(|error| format!("{}: {error}", path.display()));
    if options.diff {
        let old = read(&options.paths[0])?;
        let new = read(&options.paths[1])?;
        let report = compare::compare(&old, &new)?;
        let bytes = match options.format.unwrap_or(Format::Text) {
            Format::Sarif => json_bytes(&sarif::diff(&report))?,
            Format::Html | Format::Csv => unreachable!("only available for scan"),
            Format::CycloneDx | Format::Json | Format::Reports => json_bytes(&report.json())?,
            Format::Text => report.text(false).into_bytes(),
            Format::Markdown => report.text(true).into_bytes(),
        };
        write(options, &bytes)?;
        return Ok(0);
    }
    if let Some(name) = &options.show {
        write(options, &Rules::show(name)?)?;
        return Ok(0);
    }
    let rules = options
        .rules
        .as_deref()
        .map(|path| -> Result<_, String> {
            let date = options.as_of.clone().transpose()?;
            let rules = Rules::load(path)?;
            Ok(match date {
                Some(date) if options.date_from_today => rules.as_of_today(date),
                date => rules.as_of(date),
            })
        })
        .transpose();
    if options.check {
        let rules = rules?.ok_or("check requires --rules")?;
        let report = rules.check(&options.paths[0], options.strict)?;
        let bytes = if options.format == Some(Format::Json) {
            json_bytes(&report)?
        } else {
            report.text().into_bytes()
        };
        write(options, &bytes)?;
        return Ok(report.status());
    }
    let baseline = options.baseline.as_deref().map(read).transpose()?;
    if baseline
        .as_ref()
        .is_some_and(|bill| !compare::is_native(bill))
    {
        return Err("--baseline requires a CycloneDX scan written by oyzu-cbom".to_owned());
    }
    let stdout = io::stdout();
    let terminal = options.output.is_none() && stdout.is_terminal();
    let format = options.format.unwrap_or(if terminal {
        Format::Text
    } else {
        Format::CycloneDx
    });
    let reports = format == Format::Reports;
    let mut gate_error = None;
    let rules = match rules {
        Ok(rules) => rules,
        Err(error) if reports => {
            gate_error = Some(error);
            None
        }
        Err(error) => return Err(error),
    };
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
    let mut bill = if baseline.is_some()
        || rules.is_some()
        || matches!(format, Format::CycloneDx | Format::Reports)
    {
        scan_bill(&artifacts, reused)
    } else {
        Value::Null
    };
    let report = baseline
        .as_ref()
        .map(|old| compare::compare(old, &bill))
        .transpose()?;
    if let Some(report) = &report {
        for warning in &report.warnings {
            eprintln!("Cannot fully compare: {}", terminal_name(warning));
        }
        for scan in &scanned {
            summary(&scan.name, &scan.answer);
        }
    }
    let checked = rules
        .as_ref()
        .map(|rules| match format {
            Format::Sarif | Format::Reports => {
                rules.check_document_for_sarif(&bill, options.strict)
            }
            _ => rules.check_document(&bill, options.strict),
        })
        .transpose();
    let mut checked = match checked {
        Ok(checked) => checked,
        Err(error) if reports => {
            gate_error = Some(error);
            None
        }
        Err(error) => return Err(error),
    };
    let status = checked.as_ref().map_or(0, |report| report.status());
    if let Some(report) = checked.as_ref().filter(|_| format != Format::Json) {
        eprint!("{}", report.text());
    }
    if options.rules.is_some() && !matches!(format, Format::Text | Format::Json) {
        for scan in &scanned {
            summary(&scan.name, &scan.answer);
        }
    }
    if reused != 0 {
        eprintln!("{TOOL}: reused {reused} image layers from --kept");
    }
    if matches!(format, Format::CycloneDx | Format::Reports) {
        if let Some(report) = &report {
            report.annotate(&mut bill);
        }
    }
    if options.version_16 == Some(true) {
        cyclonedx::to_1_6(&mut bill);
    }
    let bytes = match (format, &report) {
        (Format::Text | Format::Markdown, Some(report)) => {
            report.text(format == Format::Markdown).into_bytes()
        }
        (Format::Json, Some(report)) => json_bytes(&report.json())?,
        (Format::Json, None) => match &checked {
            Some(result) => json_bytes(result)?,
            None => inventory_page(&artifacts, options.json_offset.unwrap_or(0))?,
        },
        (Format::Markdown, None) => table::report(&artifacts, true)?.into_bytes(),
        (Format::Csv, _) => table::report(&artifacts, false)?.into_bytes(),
        (Format::Text, None) => {
            // Windows consoles do not all interpret ANSI styling.
            let colour = terminal
                && !cfg!(windows)
                && std::env::var_os("NO_COLOR").is_none()
                && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
            text::report(&artifacts, colour).into_bytes()
        }
        (Format::Sarif | Format::Reports, _) => {
            let paths = scanned.iter().map(|scanned| scanned.path.as_deref());
            let paths = artifacts.iter().zip(paths).collect::<Vec<_>>();
            let mut document = if let Some(error) = gate_error.as_deref() {
                sarif::log_with_gate_error(&paths, error)
            } else if checked.is_some() {
                sarif::log_with_report(&paths, checked.as_mut())
            } else {
                sarif::log_with_baseline(&paths, report.as_ref())
            };
            if let Some(report) = &checked {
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
            let bytes = json_bytes(&document)?;
            if reports {
                let folder = options
                    .output
                    .as_deref()
                    .ok_or("reports needs an output folder")?;
                std::fs::create_dir(folder)
                    .map_err(|error| format!("{}: {error}", path_text(folder)))?;
                write_file(&folder.join("cbom.cdx.json"), &json_bytes(&bill)?)?;
                write_file(&folder.join("cbom.sarif"), &bytes)?;
                return gate_error.map_or(Ok(status), Err);
            }
            bytes
        }
        (Format::Html, _) => html::report(&artifacts)?.into_bytes(),
        (Format::CycloneDx, _) => json_bytes(&bill)?,
    };
    write(options, &bytes)?;
    Ok(status)
}

fn scan_bill(artifacts: &[Artifact], reused: usize) -> Value {
    let mut bill = cyclonedx::bill(artifacts);
    if reused != 0 {
        let properties =
            vec![json!({"name": "oyzu-cbom:kept-layers", "value": reused.to_string()})];
        #[cfg(windows)]
        let properties = {
            let mut properties = properties;
            properties.push(json!({"name": "oyzu-cbom:kept-ownership", "value": "unchecked"}));
            properties
        };
        bill["properties"] = json!(properties);
    }
    bill
}

fn write(options: &Options, bytes: &[u8]) -> Result<(), String> {
    match &options.output {
        Some(file) => write_file(file, bytes),
        None => io::stdout()
            .write_all(bytes)
            .map_err(|error| error.to_string()),
    }
}

fn write_file(file: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(file, bytes).map_err(|error| format!("{}: {error}", path_text(file)))
}

fn scan(options: &Options, format: Format) -> Result<Vec<Scanned>, String> {
    // Visit explicitly supplied symbol files once, before assemblies. Never
    // discover paths in a debug record. Keep the caller's output order.
    let mut symbols = Symbols::default();
    let paths = options.paths.iter().map(|path| (path, false));
    let source = options.source.iter().map(|path| (path, true));
    let mut inputs: Vec<_> = source
        .chain(paths)
        .enumerate()
        .map(|(index, (path, source))| {
            let sidecar = !source
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("pdb") || ext.eq_ignore_ascii_case("snupkg")
                    });
            (index, path, source, sidecar)
        })
        .collect();
    inputs.sort_by_key(|entry| !entry.3);
    // Cached layer findings cannot depend on a separately supplied symbol file.
    let cache = if inputs.first().is_some_and(|entry| entry.3) {
        None
    } else {
        options.kept.as_deref().and_then(walk::LayerCache::open)
    };
    let mut ordered = Vec::new();
    for (index, path, is_source, sidecar) in inputs {
        let failed = |error: io::Error| format!("{}: {error}", path_text(path));
        // A link that is asked for by name means what it leads to.
        let path = path.canonicalize().map_err(failed)?;
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = path_text(Path::new(name));
        let state = |path: &Path| walk::state(&path.metadata()?);
        let metadata = path.metadata().map_err(failed)?;
        let before = walk::state(&metadata).map_err(failed)?;
        let mut file = metadata
            .is_file()
            .then(|| walk::open(&path))
            .transpose()
            .map_err(failed)?;
        let mut detector = match is_source {
            true => Cryptography::of_source([]),
            false => Cryptography::new([]),
        };
        if !sidecar && !is_source {
            detector = detector.with_symbols(&symbols);
        }
        let track = options.baseline.is_some()
            || options.rules.is_some()
            || matches!(format, Format::CycloneDx | Format::Reports);
        if track {
            detector = detector.tracking_paths();
        }
        if options.source.is_some()
            || (format == Format::Json && !track)
            || (options.baseline.is_none()
                && matches!(format, Format::Csv | Format::Html | Format::Markdown))
        {
            detector = detector.naming_all();
        }
        let is_text = format == Format::Text && options.baseline.is_none();
        if is_text && !track {
            detector = detector.shortening_coverage_paths();
        }
        let (mut answer, reused) = if let Some(input) = &file {
            walk::opened(
                input,
                &path,
                &name,
                &mut detector,
                Limits::default(),
                is_source,
                cache.as_ref(),
            )
        } else if is_source {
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
        if track {
            answer["unread_paths"] = detector.unread_paths();
        }
        if let Some(input) = &mut file {
            if answer["artifact_sha256"].is_null() && !holds_a_key(&answer) {
                answer["artifact_sha256"] = json!(digest(input).map_err(failed)?);
            }
        }
        // The digest has to be that of the bytes the answer is about.
        if state(&path).map_err(failed)? != before {
            return Err(format!("{}: changed while it was read", path_text(&path)));
        }
        if is_text {
            answer["detectors"][0]["notes"] = detector.coverage_notes().into();
        }
        if sidecar && file.is_some() {
            detector.collect_symbols(&mut symbols);
        }
        ordered.push((
            index,
            Scanned {
                is_source,
                path: from_here(&path),
                name,
                answer,
                reused,
            },
        ));
    }
    ordered.sort_unstable_by_key(|(index, _)| *index);
    let mut scanned: Vec<_> = ordered.into_iter().map(|(_, item)| item).collect();
    if options.baseline.is_none()
        && format != Format::Text
        && (format != Format::Json || options.rules.is_some())
        && (options.rules.is_none() || format == Format::Json)
    {
        for item in &scanned {
            summary(&item.name, &item.answer);
        }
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
                [
                    "key",
                    "KEY",
                    "too much",
                    "too large",
                    "past the limit",
                    // One of these can be about a key.
                    "yet other reasons",
                ]
                .iter()
                .any(|word| part.contains(word))
            })
}

fn digest(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    file.rewind()?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let count = io::Read::read(file, &mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// One coverage row per input, then unread reasons and individual places.
/// Only materialize one bounded page, including JSON escaping and punctuation.
fn inventory_page(artifacts: &[Artifact<'_>], offset: usize) -> Result<Vec<u8>, String> {
    const LIMIT: usize = 16 * 1024;
    fn short(s: &str) -> &str {
        &s[..s.floor_char_boundary(384)]
    }
    let mut out = br#"{"records":["#.to_vec();
    let mut index = 0;
    let mut next = None;
    'inputs: for artifact in artifacts {
        let detector = &artifact.answer["detectors"][0];
        let artifact_name = short(artifact.name);
        let coverage = std::iter::once_with(
            || json!({"coverage":detector["state"],"source":artifact.is_source}),
        );
        let reasons = detector["reason"]
            .as_str()
            .into_iter()
            .map(|s| ("note", s))
            .chain(
                detector["parts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|s| ("unread", s)),
            )
            .map(|(kind, s)| json!({(kind):short(s),"shortened":short(s)!=s}));
        let places = artifact.answer["findings"]["cryptography"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|finding| {
                let name = finding["name"].as_str().unwrap_or_default();
                finding["occurrences"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(move |place| {
                        let location = place["location"].as_str().unwrap_or_default();
                        let caller = place["caller"].as_str().unwrap_or_default();
                        let source = place["source"].as_str().unwrap_or_default();
                        let mut row = json!({
                            "name": short(name),
                            "location": short(location),
                            "line": place["line"],
                            "usedforsecurity": place["usedforsecurity"],
                            "caller": short(caller),
                            "evidence": place["evidence"],
                            "shortened": ([name, location, caller, source].iter().any(|s| short(s) != *s))
                        });
                        if !source.is_empty() {
                            row["source_location"] = json!(short(source));
                        }
                        row
                    })
            });
        for mut row in coverage.chain(reasons).chain(places) {
            if index < offset {
                index += 1;
                continue;
            }
            row["artifact"] = json!(artifact_name);
            if artifact_name != artifact.name {
                row["shortened"] = json!(true)
            }
            let bytes = json_bytes(&row)?;
            // A row contains at most five shortened strings. Leave space for
            // the closing bracket, next offset (at most 20 digits) and newline.
            if out.len() + bytes.len() + 40 > LIMIT {
                next = Some(index);
                break 'inputs;
            }
            if index > offset {
                out.push(b',')
            }
            out.extend_from_slice(&bytes);
            index += 1;
        }
    }
    if index < offset {
        return Err("--json-offset exceeds the number of records".to_owned());
    }
    writeln!(out, "],\"next\":{}}}", json!(next)).map_err(|e| e.to_string())?;
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_pages_preserve_names_and_bound_source_locations() {
        let path = r"C:\tmp\file";
        let names = [r"\u001b", r"\u{1b}", "\x1b"];
        let long = "\x01".repeat(385);
        let places: Vec<_> = names
            .iter()
            .map(|name| {
                json!({
                    "location":path, "caller":name, "source":format!("{path}{name}:7")
                })
            })
            .chain((0..10).map(|_| json!({"location":path,"source":long})))
            .collect();
        let answer = json!({"detectors":[{"state":"covered"}],
            "findings":{"cryptography":[{"name":"SHA-256","occurrences":places}]}});
        let input = [Artifact {
            name: path,
            answer: &answer,
            is_source: false,
            sha256: None,
        }];
        let mut rows = Vec::new();
        loop {
            let bytes = inventory_page(&input, rows.len()).unwrap();
            assert!(bytes.len() <= 16384);
            let page: Value = serde_json::from_slice(&bytes).unwrap();
            let records = page["records"].as_array().unwrap();
            assert!(!records.is_empty());
            rows.extend_from_slice(records);
            if page["next"].is_null() {
                break;
            }
            assert_eq!(page["next"], rows.len());
        }
        assert_eq!(rows.len(), 14);
        for (row, name) in rows[1..4].iter().zip(names) {
            assert_eq!(row["location"], path);
            assert_eq!(row["caller"], name);
            assert_eq!(row["source_location"], format!("{path}{name}:7"));
            assert_eq!(row["shortened"], false);
        }
        for row in &rows[4..] {
            assert_eq!(row["shortened"], true);
            assert_eq!(row["source_location"], &long[..384]);
        }
    }

    #[test]
    fn gate_formats_scan_the_same_inventory_as_the_export() {
        let options = Options {
            validate: false,
            diff: false,
            check: false,
            rules: Some("broken-today".into()),
            show: None,
            as_of: None,
            date_from_today: false,
            strict: false,
            paths: vec![Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/made/rules/DigiCertGlobalRootCA.der")],
            source: None,
            kept: None,
            baseline: None,
            format: None,
            json_offset: None,
            version_16: None,
            output: None,
        };
        let bill = |format| {
            let scanned = scan(&options, format).unwrap();
            scan_bill(
                &[Artifact {
                    name: &scanned[0].name,
                    sha256: scanned[0].answer["artifact_sha256"].as_str(),
                    answer: &scanned[0].answer,
                    is_source: false,
                }],
                2,
            )
        };
        let exported = bill(Format::CycloneDx);
        assert!(exported["metadata"]["properties"].is_array());
        assert_eq!(exported["properties"][0]["name"], "oyzu-cbom:kept-layers");
        assert_eq!(exported["properties"][0]["value"], "2");
        for format in [Format::Json, Format::Sarif, Format::Reports, Format::Text] {
            assert_eq!(bill(format), exported);
        }
    }
}

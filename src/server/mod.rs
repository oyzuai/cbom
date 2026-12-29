//! Live TLS checking. File readers never call this module.

mod address;
mod hello;
mod limits;
mod names;
mod reply;
mod report;
mod run;

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    time::{Instant, SystemTime},
};

use crate::{printable, TOOL};

use self::{
    address::Target,
    hello::Offer,
    limits::{Limits, Stop, Stream},
    reply::{Failure, Reply},
    report::Report,
    run::{Plan, Probe},
};

const SSH: &str = "SSH is not in this version";
const HELP: &str = "Usage: oyzu-cbom server [OPTIONS] NAME[:PORT] ...

Connects directly to the named TLS targets. The default port is 443. Put
brackets around IPv6 literals when supplying a port. Only ask servers you own
or have permission to test. Use --allow-private to include private addresses.

The default schedule sends TLS 1.0, TLS 1.1, and older-suite TLS 1.2 hellos,
including RC4 and 3DES, to find outdated settings. Current TLS client standards
forbid those old versions and RC4. TLS probes stop before TLS authentication and
send no application data. Intrusion detection may log the hellos as a scan or
temporarily block your address. --no-legacy sends only the four modern offers.

--protocol tls             TLS is the default. SSH is not in this version.
--allow-private            Permit eligible private and loopback addresses.
--no-legacy                Omit the three legacy offers.
--format text|cyclonedx    A terminal gets text and redirected output gets a CBOM.
--output FILE, -o FILE     Write via the OS, which can authenticate to remote storage.
--max-targets N            Lower the number of target arguments (20).
--lookup-ms N              Lower the per-name lookup deadline (5000 ms).
--max-answers N            Lower the number of addresses per lookup (32).
--max-resolver-workers N   Lower the number of outstanding timed-out workers (4).
--attempt-ms N             Lower the attempt deadline (5000 ms).
--attempt-bytes N          Lower the TCP payload cap per offer (see docs/servers.md).
--max-offers N             Lower the number of offers per target (7, or 4 with --no-legacy).
--ip-attempts N            Lower the number of dials per IP (12).
--ip-ms N                  Lower the TCP work allowance per IP (45000 ms).
--ip-bytes N               Lower the TCP payload cap per IP (1300000 bytes).
--ip-timeouts N            Lower the consecutive timeout limit per IP (2).
--run-ms N                 Limit preflight and TLS probes (900000 ms).
--run-bytes N              Lower the run TCP payload cap (26000000 bytes).

The deadline ends before report output.";

#[derive(Clone, Copy)]
enum Format {
    Text,
    CycloneDx,
}

#[derive(Default)]
struct Options {
    targets: Vec<Target>,
    allow_private: bool,
    no_legacy: bool,
    format: Option<Format>,
    output: Option<PathBuf>,
    limits: Limits,
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Option<Options>, String> {
    let mut result = Options::default();
    let mut only_targets = false;
    let mut targets = BTreeSet::new();
    let mut count = 0;
    while let Some(arg) = args.next() {
        let text = arg.to_str().ok_or("invalid target or option encoding")?;
        if !only_targets {
            match text {
                "--" => {
                    only_targets = true;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--allow-private" => result.allow_private = true,
                "--no-legacy" => result.no_legacy = true,
                "--protocol" => match args.next().as_deref().and_then(OsStr::to_str) {
                    Some("tls") => {}
                    Some("ssh") => return Err(SSH.into()),
                    _ => return Err("--protocol takes tls".into()),
                },
                "--format" => {
                    result.format = Some(match args.next().as_deref().and_then(OsStr::to_str) {
                        Some("text") => Format::Text,
                        Some("cyclonedx") => Format::CycloneDx,
                        _ => return Err("--format takes text or cyclonedx".into()),
                    });
                }
                "--output" | "-o" => {
                    result.output = Some(args.next().ok_or("--output takes a file name")?.into());
                }
                flag if Limits::FLAGS.contains(&flag) => {
                    let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                    result
                        .limits
                        .lower(flag, value.to_str().unwrap_or_default())?;
                }
                flag if flag.starts_with('-') => return Err("unknown server option".into()),
                _ => {
                    add_target(text, &mut count, &mut targets, &mut result.targets)?;
                }
            }
        } else {
            add_target(text, &mut count, &mut targets, &mut result.targets)?;
        }
    }
    if count == 0 {
        return Err("name at least one TLS target".into());
    }
    if count > result.limits.targets {
        return Err(format!(
            "server takes at most {} targets",
            result.limits.targets
        ));
    }
    Ok(Some(result))
}

fn add_target(
    text: &str,
    count: &mut usize,
    unique: &mut BTreeSet<Target>,
    targets: &mut Vec<Target>,
) -> Result<(), String> {
    if text
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ssh://"))
    {
        return Err(SSH.into());
    }
    *count += 1;
    if *count > address::MAX_TARGETS {
        return Err(format!(
            "server takes at most {} targets",
            address::MAX_TARGETS
        ));
    }
    let target = Target::parse(text)?;
    if unique.insert(target.clone()) {
        targets.push(target);
    }
    Ok(())
}

/// Run the live command on the arguments after `server`.
pub fn command(args: impl Iterator<Item = OsString>) -> u8 {
    let start = Instant::now();
    let timestamp = report::utc(SystemTime::now());
    let options = match parse(args) {
        Ok(Some(options)) => options,
        Ok(None) => {
            return if writeln!(io::stdout().lock(), "{HELP}").is_ok() {
                0
            } else {
                1
            }
        }
        Err(error) => return invalid(&error),
    };
    let Options {
        targets,
        allow_private,
        no_legacy,
        format,
        output,
        limits,
    } = options;
    let end = start + limits.run;
    let (prepared, work) = match run::prepare(targets, allow_private, limits, end) {
        Ok(prepared) => prepared,
        Err(error) => return invalid(error),
    };
    let mut targets = run::execute(prepared, work, limits, end, no_legacy, ask);
    targets.sort_by_cached_key(|run| run.prepared.target.authority());
    let report = Report {
        targets,
        timestamp,
        no_legacy,
        allow_private,
    };
    let stdout = io::stdout();
    let terminal = output.is_none() && stdout.is_terminal();
    let format = format.unwrap_or(if terminal {
        Format::Text
    } else {
        Format::CycloneDx
    });
    let mut writer: Box<dyn Write> = match output {
        Some(path) => match File::create(path) {
            Ok(file) => Box::new(file),
            Err(_) => return write_failed(),
        },
        None => Box::new(stdout.lock()),
    };
    let written = match format {
        Format::Text => writer.write_all(report.text().as_bytes()),
        Format::CycloneDx => serde_json::to_writer_pretty(&mut writer, &report.bill())
            .map_err(io::Error::other)
            .and_then(|()| writer.write_all(b"\n")),
    };
    if written.and_then(|()| writer.flush()).is_err() {
        return write_failed();
    }
    report.exit()
}

fn invalid(reason: &str) -> u8 {
    eprintln!("{TOOL}: {}; no check ran", printable(reason));
    2
}

fn write_failed() -> u8 {
    eprintln!("{TOOL}: failed to write server report");
    1
}

impl reply::Source for &mut Stream {
    fn check(&self) -> Result<(), Stop> {
        self.check_time()
    }
}

fn ask(plan: Plan, target: &Target, stream: &mut Stream) -> Probe<Reply> {
    let mut probe = Probe::default();
    if let Err(stop) = stream.check_time() {
        probe.stop = Some(stop);
        return probe;
    }
    let mut random = [0; 32];
    if getrandom::fill(&mut random).is_err() {
        probe.stop = Some(Stop::Random);
        return probe;
    }
    let offer = Offer::new(plan.id);
    let name = target.sni();
    let hello = offer.hello(name, random);
    if let Err(stop) = stream.check_write(hello.len()) {
        probe.stop = Some(stop);
        return probe;
    }
    let sent = stream.write_all(&hello);
    probe.sent = stream.written >= hello.len();
    if let Err(error) = sent {
        probe.stop = Some(Stop::io(&error));
        return probe;
    }
    let response = reply::read(&mut *stream, offer, plan.read_certificates, name.is_some());
    probe.got_certificate = !response.chain.is_empty();
    probe.stop = match response.gap {
        Some(Failure::Transport(stop)) => Some(stop),
        Some(Failure::Limit(_)) => Some(Stop::ReplyLimit),
        _ => None,
    };
    if response.close_alerts {
        if let Some(selected) = response.selected {
            let [major, minor] = selected.version.min(0x0303).to_be_bytes();
            let alerts = [21, major, minor, 0, 2, 1, 90, 21, major, minor, 0, 2, 1, 0];
            if stream.check_write(alerts.len()).is_ok() {
                if let Err(error) = stream.write_all(&alerts) {
                    probe.stop = Some(Stop::io(&error));
                }
            }
        }
    }
    if let Err(stop) = stream.check_time() {
        probe.stop = Some(stop);
    }
    probe.value = Some(response);
    probe
}

/// Exercise the same byte reader used by the command without opening a socket.
#[doc(hidden)]
pub fn fuzz_reply(data: &[u8]) -> String {
    let Some((&id, body)) = data.split_first() else {
        return String::new();
    };
    let offer = Offer::new(id % 7 + 1);
    let input = io::Cursor::new(&body[..body.len().min(limits::LARGE_OFFER)]);
    let parsed = reply::read(input, offer, matches!(offer.id, 1 | 5), id & 0x80 != 0);
    format!("{parsed:?}")
}

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{mpsc, Arc},
    thread::{self, JoinHandle},
    time::Instant,
};

use super::{
    address::{AddressPolicy, Checked, Host, Target},
    hello::Offer,
    limits::{IpWork, Limits, Stop, Stream, Window, LARGE_OFFER, PAUSE, SMALL_OFFER},
};

type Resolver = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

#[derive(Debug)]
pub(super) struct Prepared {
    pub(super) target: Target,
    pub(super) pin: Result<(Checked, usize), Stop>,
}

pub(super) fn prepare(
    targets: Vec<Target>,
    allow_private: bool,
    limits: Limits,
    run_end: Instant,
) -> Result<Vec<Prepared>, &'static str> {
    preflight(
        targets,
        &AddressPolicy::new(allow_private),
        limits,
        run_end,
        Arc::new(move |name, port| super::address::resolve(name, port, limits.answers + 1)),
    )
}

fn preflight(
    targets: Vec<Target>,
    policy: &AddressPolicy,
    limits: Limits,
    run_end: Instant,
    resolve: Resolver,
) -> Result<Vec<Prepared>, &'static str> {
    // Check literals before any DNS work, even if they were given last.
    let literals = targets
        .iter()
        .map(|target| match target.host {
            Host::Ip(ip) => policy.pin([SocketAddr::new(ip, target.port)], target.port),
            Host::Dns(_) => Ok(None),
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut cache = BTreeMap::new();
    let mut abandoned = Vec::new();
    let mut prepared = Vec::new();
    for (target, literal) in targets.into_iter().zip(literals) {
        let pin = match (&target.host, literal) {
            (_, Some(pin)) => Ok(pin),
            (Host::Dns(name), None) => match cache.entry(name.clone()).or_insert_with(|| {
                lookup(
                    name,
                    target.port,
                    limits,
                    run_end,
                    Arc::clone(&resolve),
                    &mut abandoned,
                )
            }) {
                Err(stop) => Err(*stop),
                Ok(addresses) => {
                    let pin = policy
                        .pin(addresses.iter().copied(), target.port)?
                        .ok_or(Stop::LookupEmpty);
                    if addresses.len() > limits.answers {
                        Err(Stop::LookupOversized)
                    } else {
                        pin
                    }
                }
            },
            (Host::Ip(_), None) => unreachable!("a literal has one address"),
        };
        prepared.push(Prepared { target, pin });
    }
    Ok(prepared)
}

fn lookup(
    name: &str,
    port: u16,
    limits: Limits,
    run_end: Instant,
    resolve: Resolver,
    abandoned: &mut Vec<JoinHandle<()>>,
) -> Result<Vec<SocketAddr>, Stop> {
    let start = Instant::now();
    if start >= run_end {
        return Err(Stop::RunTime);
    }
    abandoned.retain(|worker| !worker.is_finished());
    if abandoned.len() >= limits.workers {
        return Err(Stop::LookupWorkers);
    }
    let deadline = (start + limits.lookup).min(run_end);
    let (send, receive) = mpsc::sync_channel(1);
    let name = name.to_owned();
    let worker = thread::Builder::new()
        .spawn(move || {
            let _ = send.send(resolve(&name, port));
        })
        .map_err(|_| Stop::LookupFailed)?;
    let answer = receive.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let now = Instant::now();
    if now >= deadline || matches!(answer, Err(mpsc::RecvTimeoutError::Timeout)) {
        drop(receive);
        abandoned.push(worker);
        return Err(if deadline == run_end {
            Stop::RunTime
        } else {
            Stop::LookupTimeout
        });
    }
    let mut addresses =
        answer
            .map_err(|_| Stop::LookupFailed)?
            .map_err(|error| match error.kind() {
                io::ErrorKind::Unsupported => Stop::LookupPolicy,
                _ => Stop::LookupFailed,
            })?;
    addresses.truncate(limits.answers + 1);
    if addresses.is_empty() {
        return Err(Stop::LookupEmpty);
    }
    Ok(addresses)
}

#[derive(Default)]
pub(super) struct Probe<T> {
    pub(super) sent: bool,
    pub(super) value: Option<T>,
    pub(super) stop: Option<Stop>,
    pub(super) got_certificate: bool,
}

impl<T> Probe<T> {
    fn skipped(stop: Stop) -> Self {
        Self {
            sent: false,
            value: None,
            stop: Some(stop),
            got_certificate: false,
        }
    }
}

pub(super) struct TargetRun<T> {
    pub(super) prepared: Prepared,
    pub(super) offers: Vec<Probe<T>>,
    pub(super) not_reached: Option<Stop>,
}

impl<T> TargetRun<T> {
    pub(super) fn hit_limit(&self) -> bool {
        self.not_reached.is_some_and(Stop::limit)
            || self
                .offers
                .iter()
                .any(|offer| offer.stop.is_some_and(Stop::limit))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Plan {
    pub(super) id: u8,
    pub(super) read_certificates: bool,
}

impl Plan {
    fn byte_limit(self) -> usize {
        if self.id <= 4 || self.read_certificates {
            LARGE_OFFER
        } else {
            SMALL_OFFER
        }
    }
}

pub(super) fn execute<T>(
    targets: Vec<Prepared>,
    limits: Limits,
    run_end: Instant,
    no_legacy: bool,
    mut ask: impl FnMut(Plan, &Target, &[u8], &mut Stream) -> Probe<T>,
) -> Vec<TargetRun<T>> {
    let mut ip_work = BTreeMap::<IpAddr, IpWork>::new();
    let mut run_bytes = 0;
    let mut last_attempt = None;
    let mut report = Vec::new();
    for prepared in targets {
        let mut offers = Vec::new();
        let mut not_reached = prepared.pin.err();
        let mut reached = false;
        let mut finished = not_reached;
        let mut got_certificate = false;
        for id in 1..=if no_legacy { 4 } else { 7 } {
            let plan = Plan {
                id,
                read_certificates: id == 1 || (id == 5 && !got_certificate),
            };
            let attempt = (|| -> Result<Probe<T>, Stop> {
                if let Some(stop) = finished {
                    return Err(stop);
                }
                if Instant::now() >= run_end {
                    return Err(Stop::RunTime);
                }
                if run_bytes >= limits.run_bytes {
                    return Err(Stop::RunBytes);
                }
                if usize::from(id) > limits.offers {
                    return Err(Stop::TargetAttempts);
                }
                let (pin, _) = prepared.pin?;
                let ip = ip_work.entry(pin.socket().ip()).or_default();
                ip.check(limits)?;
                let ip_start = Instant::now();
                let mut random = [0; 32];
                getrandom::fill(&mut random).map_err(|_| Stop::Random)?;
                let hello = Offer::new(id).hello(prepared.target.sni(), random);
                let earliest = last_attempt.map_or(ip_start, |end| end + PAUSE);
                let ip_end = ip_start + limits.ip_time.saturating_sub(ip.time);
                let wake = earliest.min(run_end).min(ip_end);
                thread::sleep(wake.saturating_duration_since(Instant::now()));
                let dial_start = Instant::now();
                let window = Window::new(
                    limits,
                    run_end,
                    run_bytes,
                    ip,
                    ip_start,
                    dial_start,
                    plan.byte_limit(),
                );
                let remaining = window.remaining().inspect_err(|_| {
                    ip.time += dial_start - ip_start;
                })?;
                window.check_bytes(0, hello.len())?;
                let connected = super::address::connect(pin, remaining);
                let (answer, bytes) = match connected {
                    Ok(socket) => {
                        reached = true;
                        let mut stream = Stream::new(socket, window);
                        let answer = ask(plan, &prepared.target, &hello, &mut stream);
                        let bytes = stream.used;
                        drop(stream);
                        (answer, bytes)
                    }
                    Err(error) => {
                        let stop = window
                            .remaining()
                            .err()
                            .unwrap_or_else(|| match error.kind() {
                                io::ErrorKind::ConnectionRefused => Stop::DialRefused,
                                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                                    Stop::Timeout
                                }
                                _ => Stop::DialFailed,
                            });
                        (Probe::skipped(stop), 0)
                    }
                };
                let end = Instant::now();
                ip.record(end - ip_start, bytes, answer.stop);
                run_bytes += bytes;
                last_attempt = Some(end);
                if answer.stop == Some(Stop::DialRefused) {
                    finished = answer.stop;
                }
                got_certificate |= answer.got_certificate;
                Ok(answer)
            })()
            .unwrap_or_else(|stop| {
                if !matches!(stop, Stop::RunBytes | Stop::IpBytes | Stop::AttemptBytes) {
                    finished = Some(stop);
                }
                Probe::skipped(stop)
            });
            if !reached && not_reached.is_none() {
                not_reached = attempt.stop;
            }
            offers.push(attempt);
        }
        if reached {
            not_reached = None;
        }
        report.push(TargetRun {
            prepared,
            offers,
            not_reached,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn names(inputs: &[&str]) -> Vec<Target> {
        inputs
            .iter()
            .map(|name| Target::parse(name).unwrap())
            .collect()
    }

    #[test]
    fn a_shorter_hello_can_use_the_budget_after_a_longer_one_does_not_fit() {
        use std::net::TcpListener;
        let long_peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let short_peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let long = long_peer.local_addr().unwrap();
        let short = short_peer.local_addr().unwrap();
        let limits = Limits {
            offers: 1,
            run_bytes: super::super::hello::Offer::new(1)
                .hello(None, [0; 32])
                .len(),
            ..Limits::default()
        };
        let end = Instant::now() + Duration::from_secs(5);
        let prepared = preflight(
            names(&[
                &format!("loopback.test:{}", long.port()),
                &short.to_string(),
            ]),
            &AddressPolicy::new(true),
            limits,
            end,
            Arc::new(move |_, _| Ok(vec![long])),
        )
        .unwrap();
        let results = execute(prepared, limits, end, true, super::super::ask);
        assert_eq!(results[0].not_reached, Some(Stop::RunBytes));
        assert!(!results[0].offers[0].sent);
        assert!(results[1].not_reached.is_none());
        assert!(results[1].offers[0].sent);
        long_peer.set_nonblocking(true).unwrap();
        assert_eq!(
            long_peer.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn an_offer_that_does_not_fit_is_skipped_before_the_pause() {
        use std::{io::Write, net::TcpListener};

        let peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = peer.local_addr().unwrap();
        let hello_size = Offer::new(1).hello(None, [0; 32]).len();
        let limits = Limits {
            offers: 1,
            run_bytes: hello_size * 2,
            ip_time: PAUSE - Duration::from_millis(25),
            ..Limits::default()
        };
        let end = Instant::now() + Duration::from_secs(5);
        let prepared = preflight(
            names(&[
                &socket.to_string(),
                &format!("loopback.test:{}", socket.port()),
            ]),
            &AddressPolicy::new(true),
            limits,
            end,
            Arc::new(move |_, _| Ok(vec![socket])),
        )
        .unwrap();
        let results = execute(prepared, limits, end, true, |_, _, hello, stream| {
            stream.write_all(hello).unwrap();
            Probe::<()>::default()
        });
        assert!(results[0].not_reached.is_none());
        assert_eq!(results[1].not_reached, Some(Stop::RunBytes));
    }

    #[test]
    fn one_lookup_for_multiple_ports_and_no_lookup_before_literal_validation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let resolve: Resolver = Arc::new(move |_, port| {
            assert_eq!(counted.fetch_add(1, Ordering::Relaxed), 0);
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        });
        let end = Instant::now() + Duration::from_secs(2);
        let limits = Limits::default();
        let policy = AddressPolicy::new(true);
        assert!(preflight(
            names(&["a.test", "::"]),
            &policy,
            limits,
            end,
            Arc::clone(&resolve)
        )
        .is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let ready = preflight(
            names(&["a.test", "A.test.:888"]),
            &policy,
            limits,
            end,
            resolve,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(ready[0].pin.unwrap().0.socket().port(), 443);
        assert_eq!(ready[1].pin.unwrap().0.socket().port(), 888);
    }

    #[test]
    fn lookup_limit_counts_answers_before_deduplication() {
        let end = Instant::now() + Duration::from_secs(2);
        let ready = preflight(
            names(&[
                "maximum.test",
                "oversized.test",
                "failed.test",
                "empty.test",
            ]),
            &AddressPolicy::new(true),
            Limits::default(),
            end,
            Arc::new(|name, port| {
                let count = match name {
                    "maximum.test" => 32,
                    "oversized.test" => 33,
                    "empty.test" => 0,
                    _ => return Err(io::Error::other("lookup failed")),
                };
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port)); count])
            }),
        )
        .unwrap();
        assert_eq!(ready[0].pin.unwrap().1, 1);
        for (target, expected) in
            ready[1..]
                .iter()
                .zip([Stop::LookupOversized, Stop::LookupFailed, Stop::LookupEmpty])
        {
            assert_eq!(target.pin.unwrap_err(), expected);
        }
    }

    #[test]
    fn timed_out_workers_cannot_pin_an_address_or_start_a_fifth_lookup() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let hold = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let blocked = Arc::clone(&hold);
        let end = Instant::now() + Duration::from_secs(5);
        let limits = Limits {
            lookup: Duration::from_millis(20),
            ..Limits::default()
        };
        let ready = preflight(
            names(&[
                "a.test",
                "b.test",
                "c.test",
                "d.test",
                "e.test",
                "127.0.0.1",
            ]),
            &AddressPolicy::new(true),
            limits,
            end,
            Arc::new(move |_, port| {
                counted.fetch_add(1, Ordering::Relaxed);
                let (lock, wake) = &*blocked;
                drop(
                    wake.wait_while(lock.lock().unwrap(), |released| !*released)
                        .unwrap(),
                );
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            }),
        )
        .unwrap();
        let (lock, wake) = &*hold;
        *lock.lock().unwrap() = true;
        wake.notify_all();
        assert!(calls.load(Ordering::Relaxed) <= 4);
        assert!(ready[..4]
            .iter()
            .all(|target| target.pin.unwrap_err() == Stop::LookupTimeout));
        assert_eq!(ready[4].pin.unwrap_err(), Stop::LookupWorkers);
        assert!(ready[5].pin.is_ok());
    }
}

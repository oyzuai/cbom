use std::{
    fmt,
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use super::address::{MAX_ANSWERS, MAX_TARGETS};

pub(super) const PAUSE: Duration = Duration::from_millis(250);
pub(super) const LARGE_OFFER: usize = 250_000;
pub(super) const SMALL_OFFER: usize = 16_384;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub(super) targets: usize,
    pub(super) lookup: Duration,
    pub(super) answers: usize,
    pub(super) workers: usize,
    pub(super) attempt: Duration,
    pub(super) attempt_bytes: usize,
    pub(super) offers: usize,
    pub(super) ip_attempts: usize,
    pub(super) ip_time: Duration,
    pub(super) ip_bytes: usize,
    pub(super) ip_timeouts: usize,
    pub(super) run: Duration,
    pub(super) run_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            targets: MAX_TARGETS,
            lookup: Duration::from_secs(5),
            answers: MAX_ANSWERS,
            workers: 4,
            attempt: Duration::from_secs(5),
            attempt_bytes: LARGE_OFFER,
            offers: 7,
            ip_attempts: 12,
            ip_time: Duration::from_secs(45),
            ip_bytes: 1_300_000,
            ip_timeouts: 2,
            run: Duration::from_secs(900),
            run_bytes: 26_000_000,
        }
    }
}

impl Limits {
    pub(super) const FLAGS: [&'static str; 13] = [
        "--max-targets",
        "--lookup-ms",
        "--max-answers",
        "--max-resolver-workers",
        "--attempt-ms",
        "--attempt-bytes",
        "--max-offers",
        "--ip-attempts",
        "--ip-ms",
        "--ip-bytes",
        "--ip-timeouts",
        "--run-ms",
        "--run-bytes",
    ];

    pub(super) fn lower(&mut self, flag: &str, text: &str) -> Result<(), String> {
        let invalid = || format!("{flag} needs a positive number within its fixed limit");
        let value = text
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0 && text.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(invalid)?;
        let cap = Self::default();
        let (field, max) = match flag {
            "--max-targets" => (&mut self.targets, cap.targets),
            "--max-answers" => (&mut self.answers, cap.answers),
            "--max-resolver-workers" => (&mut self.workers, cap.workers),
            "--attempt-bytes" => (&mut self.attempt_bytes, cap.attempt_bytes),
            "--max-offers" => (&mut self.offers, cap.offers),
            "--ip-attempts" => (&mut self.ip_attempts, cap.ip_attempts),
            "--ip-bytes" => (&mut self.ip_bytes, cap.ip_bytes),
            "--ip-timeouts" => (&mut self.ip_timeouts, cap.ip_timeouts),
            "--run-bytes" => (&mut self.run_bytes, cap.run_bytes),
            _ => {
                let (field, max) = match flag {
                    "--lookup-ms" => (&mut self.lookup, cap.lookup),
                    "--attempt-ms" => (&mut self.attempt, cap.attempt),
                    "--ip-ms" => (&mut self.ip_time, cap.ip_time),
                    "--run-ms" => (&mut self.run, cap.run),
                    _ => return Err(invalid()),
                };
                if value as u128 > max.as_millis() {
                    return Err(invalid());
                }
                *field = Duration::from_millis(value as u64);
                return Ok(());
            }
        };
        if value > max {
            return Err(invalid());
        }
        *field = value;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stop {
    Timeout,
    AttemptBytes,
    ReplyLimit,
    TargetAttempts,
    IpAttempts,
    IpTime,
    IpBytes,
    IpTimeouts(usize),
    RunTime,
    RunBytes,
    LookupTimeout,
    LookupWorkers,
    LookupOversized,
    LookupPolicy,
    LookupFailed,
    LookupEmpty,
    DialRefused,
    DialFailed,
    Closed,
    Reset,
    Io,
    Random,
}

impl Stop {
    pub(super) fn limit(self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::AttemptBytes
                | Self::ReplyLimit
                | Self::TargetAttempts
                | Self::IpAttempts
                | Self::IpTime
                | Self::IpBytes
                | Self::IpTimeouts(_)
                | Self::RunTime
                | Self::RunBytes
                | Self::LookupTimeout
                | Self::LookupWorkers
                | Self::LookupOversized
        )
    }

    pub(super) fn io(error: &io::Error) -> Self {
        if let Some(stop) = error.get_ref().and_then(|e| e.downcast_ref::<Self>()) {
            return *stop;
        }
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            io::ErrorKind::UnexpectedEof | io::ErrorKind::WriteZero => Self::Closed,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Self::Reset,
            _ => Self::Io,
        }
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout => "timeout",
            Self::AttemptBytes => "attempt byte limit reached",
            Self::ReplyLimit => "TLS input limit reached",
            Self::TargetAttempts => "target offer limit reached",
            Self::IpAttempts => "IP attempt limit reached",
            Self::IpTime => "IP time limit reached",
            Self::IpBytes => "IP byte limit reached",
            Self::IpTimeouts(n) => return write!(f, "{n} consecutive timeouts"),
            Self::RunTime => "run time limit reached",
            Self::RunBytes => "run byte limit reached",
            Self::LookupTimeout => "lookup timed out",
            Self::LookupWorkers => "resolver not answering, lookup not started",
            Self::LookupOversized => "lookup returned too many addresses",
            Self::LookupPolicy => "name-service configuration is unsupported",
            Self::LookupFailed => "lookup failed",
            Self::LookupEmpty => "lookup returned no addresses",
            Self::DialRefused => "TCP connection refused",
            Self::DialFailed => "TCP connection failed",
            Self::Closed => "peer closed the connection",
            Self::Reset => "connection reset",
            Self::Io => "socket I/O failed",
            Self::Random => "operating system random bytes unavailable",
        })
    }
}

impl std::error::Error for Stop {}

#[derive(Default)]
pub(super) struct IpWork {
    pub(super) attempts: usize,
    pub(super) time: Duration,
    pub(super) bytes: usize,
    pub(super) timeouts: usize,
}

impl IpWork {
    pub(super) fn check(&self, limits: Limits) -> Result<(), Stop> {
        if self.attempts >= limits.ip_attempts {
            Err(Stop::IpAttempts)
        } else if self.time >= limits.ip_time {
            Err(Stop::IpTime)
        } else if self.bytes >= limits.ip_bytes {
            Err(Stop::IpBytes)
        } else if self.timeouts >= limits.ip_timeouts {
            Err(Stop::IpTimeouts(self.timeouts))
        } else {
            Ok(())
        }
    }

    pub(super) fn record(&mut self, duration: Duration, bytes: usize, stopped: Option<Stop>) {
        self.attempts += 1;
        self.time += duration;
        self.bytes += bytes;
        self.timeouts = if stopped == Some(Stop::Timeout) {
            self.timeouts + 1
        } else {
            0
        };
    }
}

#[derive(Clone, Copy)]
pub(super) struct Window {
    pub(super) end: Instant,
    time_stop: Stop,
    bytes: usize,
    byte_stop: Stop,
}

impl Window {
    pub(super) fn new(
        limits: Limits,
        run_end: Instant,
        run_used: usize,
        ip: &IpWork,
        ip_start: Instant,
        offer_bytes: usize,
    ) -> Self {
        let (end, time_stop) = [
            (run_end, Stop::RunTime),
            (
                ip_start + limits.ip_time.saturating_sub(ip.time),
                Stop::IpTime,
            ),
        ]
        .into_iter()
        .min_by_key(|&(end, _)| end)
        .unwrap();
        let (bytes, byte_stop) = [
            (limits.run_bytes.saturating_sub(run_used), Stop::RunBytes),
            (limits.ip_bytes.saturating_sub(ip.bytes), Stop::IpBytes),
            (limits.attempt_bytes.min(offer_bytes), Stop::AttemptBytes),
        ]
        .into_iter()
        .min_by_key(|&(bytes, _)| bytes)
        .unwrap();
        Self {
            end,
            time_stop,
            bytes,
            byte_stop,
        }
    }

    pub(super) fn start_attempt(mut self, start: Instant, limit: Duration) -> Self {
        let end = start + limit;
        if end < self.end {
            self.end = end;
            self.time_stop = Stop::Timeout;
        }
        self
    }

    pub(super) fn remaining(self) -> Result<Duration, Stop> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(self.time_stop)
    }

    pub(super) fn check_bytes(self, used: usize, size: usize) -> Result<(), Stop> {
        if size > self.bytes.saturating_sub(used) {
            return Err(self.byte_stop);
        }
        Ok(())
    }

    fn grant(self, used: usize, wanted: usize) -> io::Result<(Duration, usize)> {
        let time = self.remaining().map_err(io::Error::other)?;
        let bytes = self.bytes.saturating_sub(used).min(wanted);
        if bytes == 0 {
            return Err(io::Error::other(self.byte_stop));
        }
        Ok((time, bytes))
    }
}

pub(super) struct Stream {
    socket: TcpStream,
    window: Window,
    pub(super) used: usize,
    pub(super) written: usize,
}

impl Stream {
    pub(super) fn new(socket: TcpStream, window: Window) -> Self {
        Self {
            socket,
            window,
            used: 0,
            written: 0,
        }
    }

    pub(super) fn check_time(&self) -> Result<(), Stop> {
        self.window.remaining().map(|_| ())
    }

    pub(super) fn check_write(&self, size: usize) -> Result<(), Stop> {
        self.check_time()?;
        self.window.check_bytes(self.used, size)
    }

    fn finish(&mut self, io: io::Result<usize>, write: bool) -> io::Result<usize> {
        if let Ok(size) = io {
            self.used += size;
            if write {
                self.written += size;
            }
        }
        self.check_time().map_err(io::Error::other)?;
        io.map_err(|error| match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                io::Error::other(self.window.time_stop)
            }
            _ => error,
        })
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let (time, size) = self.window.grant(self.used, buffer.len())?;
        self.socket.set_read_timeout(Some(time))?;
        let got = self.socket.read(&mut buffer[..size]);
        self.finish(got, false)
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let (time, size) = self.window.grant(self.used, buffer.len())?;
        self.socket.set_write_timeout(Some(time))?;
        let sent = self.socket.write(&buffer[..size]);
        self.finish(sent, true)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_ip_limit_stops_work_and_other_results_break_a_timeout_streak() {
        let limits = Limits::default();
        let mut ip = IpWork::default();
        for attempt in 0..limits.ip_attempts {
            assert_eq!(ip.check(limits), Ok(()), "{attempt}");
            ip.record(Duration::ZERO, 0, Some(Stop::DialFailed));
        }
        assert_eq!(ip.check(limits), Err(Stop::IpAttempts));
        let mut ip = IpWork {
            time: limits.ip_time,
            ..IpWork::default()
        };
        assert_eq!(ip.check(limits), Err(Stop::IpTime));
        ip.time = Duration::ZERO;
        ip.bytes = limits.ip_bytes;
        assert_eq!(ip.check(limits), Err(Stop::IpBytes));
        ip.bytes -= 1;
        ip.record(Duration::ZERO, 0, Some(Stop::Timeout));
        assert_eq!(ip.check(limits), Ok(()));
        ip.record(Duration::ZERO, 0, Some(Stop::Reset));
        ip.record(Duration::ZERO, 0, Some(Stop::Timeout));
        assert_eq!(ip.check(limits), Ok(()));
        ip.record(Duration::ZERO, 0, Some(Stop::Timeout));
        assert_eq!(ip.check(limits), Err(Stop::IpTimeouts(2)));
    }

    #[test]
    fn smallest_byte_and_time_remainders_win_independently() {
        let limits = Limits::default();
        assert_eq!(limits.run_bytes, 26_000_000);
        assert_eq!(limits.run, Duration::from_secs(900));
        let now = Instant::now();
        let ip = IpWork {
            time: Duration::from_secs(44),
            bytes: limits.ip_bytes - 100,
            ..IpWork::default()
        };
        for (run_used, offer, bytes, reason) in [
            (limits.run_bytes - 10, LARGE_OFFER, 10, Stop::RunBytes),
            (0, LARGE_OFFER, 100, Stop::IpBytes),
            (0, 50, 50, Stop::AttemptBytes),
        ] {
            let window = Window::new(limits, now + limits.run, run_used, &ip, now, offer)
                .start_attempt(now, limits.attempt);
            assert_eq!(window.time_stop, Stop::IpTime);
            assert_eq!(window.end, now + Duration::from_secs(1));
            assert_eq!(window.grant(bytes - 1, 2).unwrap().1, 1);
            assert_eq!(Stop::io(&window.grant(bytes, 1).unwrap_err()), reason);
        }
        let ip = IpWork::default();
        let window =
            Window::new(limits, now, 0, &ip, now, LARGE_OFFER).start_attempt(now, limits.attempt);
        assert_eq!(window.remaining(), Err(Stop::RunTime));
        let window = Window::new(limits, now + limits.run, 0, &ip, now, LARGE_OFFER)
            .start_attempt(now, limits.attempt);
        assert_eq!(window.end, now + limits.attempt);
        assert_eq!(window.time_stop, Stop::Timeout);
    }
}

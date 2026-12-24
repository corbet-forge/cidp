//! An [`Http`] with an AIMD limit on requests in flight and no fixed pace.
//!
//! It starts at a limit of 1. After `limit` consecutive good answers the
//! limit grows by 1 (no ceiling: the number of selected repositories is the
//! natural bound). It halves (minimum 1) on a 429, on a 403 carrying
//! `x-ratelimit-remaining: 0`, on a 5xx, on a transport error, and on an
//! answer slower than three times the baseline (the median of the first
//! eight good answers), at most once per window of `limit` answers. A
//! waiting request holds no slot. GET and HEAD are retried after such an
//! event (except a slow answer, which is kept), at most six retries, then the last answer or error is returned
//! unchanged. A write is never retried by the transport.
//!
//! Time and sleeping come through [`Clock`] so tests run without real waiting.

use cidf::http::{Http, Method, Request, Response};
use cidf::Error;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// How a transport measures time and waits. The production transport uses
/// [`RealClock`]; tests inject a fake.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    fn sleep(&self, duration: Duration);
    /// Unix seconds, for a `x-ratelimit-reset` header.
    fn unix_secs(&self) -> f64;
}

/// The wall clock.
pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            std::thread::sleep(duration);
        }
    }
    fn unix_secs(&self) -> f64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }
}

/// How many recent good answers the latency baseline is the median of, and how many it needs before it judges.
const BASELINE_WINDOW: usize = 32;
const BASELINE_MIN: usize = 8;

struct State {
    limit: u32,
    in_flight: u32,
    consecutive_good: u32,
    /// Answers since the last halving (the halving window).
    since_halving: u32,
    /// The latencies of the most recent good answers (a rolling window), whose median is the baseline.
    baseline: std::collections::VecDeque<Duration>,
    /// A wait the forge stated: no request starts before it, whichever thread met it.
    not_before: Option<Instant>,
    backoff: Duration,
}

impl State {
    fn new() -> Self {
        Self {
            limit: 1,
            in_flight: 0,
            consecutive_good: 0,
            since_halving: 0,
            baseline: std::collections::VecDeque::new(),
            not_before: None,
            backoff: Duration::from_secs(1),
        }
    }
    fn median(&self) -> Option<Duration> {
        if self.baseline.is_empty() {
            return None;
        }
        let mut v: Vec<Duration> = self.baseline.iter().copied().collect();
        v.sort();
        let n = v.len();
        Some(if n % 2 == 1 {
            v[n / 2]
        } else {
            (v[n / 2 - 1] + v[n / 2]) / 2
        })
    }
    fn halve(&mut self) {
        if self.since_halving < self.limit {
            return;
        }
        self.limit = (self.limit / 2).max(1);
        self.consecutive_good = 0;
        self.since_halving = 0;
    }
    fn good(&mut self, latency: Duration) {
        self.since_halving += 1;
        if self.baseline.len() == BASELINE_WINDOW {
            self.baseline.pop_front();
        }
        self.baseline.push_back(latency);
        self.consecutive_good += 1;
        if self.consecutive_good >= self.limit {
            self.limit += 1;
            self.consecutive_good = 0;
        }
        self.backoff = Duration::from_secs(1);
    }
}

/// A retryable event of one exchange.
enum Event {
    /// A new wait: an explicit duration, or the current backoff.
    Wait(Option<Duration>),
    /// Latency above three times the baseline: the answer is kept, the limit halves.
    Slow,
    /// Good answer (latency included by the caller).
    Good(Duration),
    /// Not a signal at all (e.g. a 404): neither good nor bad.
    Neutral,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The wait a 429 (or rate-limited 403) states: `retry-after` in seconds, or
/// `x-ratelimit-reset` as the seconds until that Unix second.
fn stated_wait(response: &Response, clock: &dyn Clock) -> Option<Duration> {
    if let Some(v) = header(&response.headers, "retry-after") {
        if let Ok(secs) = v.trim().parse::<f64>() {
            return Some(Duration::from_secs_f64(secs.max(0.0)));
        }
    }
    if let Some(v) = header(&response.headers, "x-ratelimit-reset") {
        if let Ok(at) = v.trim().parse::<f64>() {
            let left = at - clock.unix_secs();
            return Some(Duration::from_secs_f64(left.max(0.0)));
        }
    }
    None
}

fn rate_limited(response: &Response) -> bool {
    response.status == 429
        || (response.status == 403
            && header(&response.headers, "x-ratelimit-remaining").is_some_and(|v| v.trim() == "0"))
}

/// What a repeated read says, so that a slow forge shows in the run's log: the address without its query, the wait, and
/// the answer or the transport's error, cut short.
fn retry_line(request: &Request, outcome: &cidf::Result<Response>, wait: Duration) -> String {
    let url = request.url.split('?').next().unwrap_or_default();
    let why = match outcome {
        Ok(response) => format!("status {}", response.status),
        Err(error) => error.to_string().chars().take(200).collect(),
    };
    format!(
        "cidp: read repeated after {} s: {url}: {why}",
        wait.as_secs_f64()
    )
}

/// A slot of the gate, held for one exchange and given back when it ends, by a panic too.
struct Slot<'a, H: Http>(&'a Adaptive<H>);

impl<H: Http> Drop for Slot<'_, H> {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// An AIMD transport over an inner [`Http`].
pub struct Adaptive<H: Http> {
    inner: H,
    clock: Box<dyn Clock>,
    state: Mutex<State>,
    gate: Condvar,
}

impl<H: Http> Adaptive<H> {
    /// A gate over `inner` with the real clock.
    pub fn new(inner: H) -> Self {
        Self::with_clock(inner, Box::new(RealClock))
    }
    pub fn with_clock(inner: H, clock: Box<dyn Clock>) -> Self {
        Self {
            inner,
            clock,
            state: Mutex::new(State::new()),
            gate: Condvar::new(),
        }
    }
    /// The current in-flight limit (tests).
    pub fn limit(&self) -> u32 {
        self.lock().limit
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn acquire(&self) {
        let mut s = self.lock();
        loop {
            if let Some(until) = s.not_before {
                let now = self.clock.now();
                if until > now {
                    // A stated wait holds every thread, not only the one that met it.
                    let wait = until - now;
                    drop(s);
                    self.clock.sleep(wait);
                    s = self.lock();
                    continue;
                }
                s.not_before = None;
            }
            if s.in_flight < s.limit {
                break;
            }
            s = self.gate.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.in_flight += 1;
    }
    fn release(&self) {
        let mut s = self.lock();
        s.in_flight = s.in_flight.saturating_sub(1);
        drop(s);
        self.gate.notify_all();
    }
    fn on_good(&self, latency: Duration) {
        self.lock().good(latency);
    }
    fn on_bad(&self, wait: Option<Duration>) -> Duration {
        let mut s = self.lock();
        s.since_halving += 1;
        s.halve();
        s.consecutive_good = 0;
        let w = wait.unwrap_or(s.backoff);
        s.backoff = (s.backoff * 2).min(Duration::from_secs(60));
        // Every thread honours it; the retrying thread then needs no wait of its own.
        let until = self.clock.now() + w;
        if s.not_before.is_none_or(|n| n < until) {
            s.not_before = Some(until);
        }
        w
    }
    fn on_slow(&self) {
        let mut s = self.lock();
        s.since_halving += 1;
        s.halve();
        s.consecutive_good = 0;
    }
    fn is_slow(&self, latency: Duration) -> bool {
        let s = self.lock();
        let Some(base) = s.median() else {
            return false;
        };
        !base.is_zero() && latency > base * 3
    }
    fn baseline_len(&self) -> usize {
        self.lock().baseline.len()
    }
}

impl<H: Http> Http for Adaptive<H> {
    fn send(&self, request: &Request) -> cidf::Result<Response> {
        let read_only = matches!(request.method, Method::Get | Method::Head);
        let mut retries = 0u32;
        loop {
            self.acquire();
            let slot = Slot(self);
            let started = self.clock.now();
            let outcome = self.inner.send(request);
            let latency = self.clock.now().saturating_duration_since(started);
            drop(slot);

            let event: Event = match &outcome {
                Ok(response) => {
                    if rate_limited(response) {
                        Event::Wait(stated_wait(response, &*self.clock))
                    } else if (500..=599).contains(&response.status) {
                        Event::Wait(None)
                    } else if self.baseline_len() >= BASELINE_MIN && self.is_slow(latency) {
                        Event::Slow
                    } else {
                        Event::Good(latency)
                    }
                }
                Err(Error::Transport { .. }) => Event::Wait(None),
                Err(_) => Event::Neutral,
            };
            match event {
                Event::Good(lat) => {
                    self.on_good(lat);
                    return outcome;
                }
                Event::Neutral => return outcome,
                Event::Slow => {
                    // The answer is good data, only late: it is kept, and the limit is what answers the lateness.
                    self.on_slow();
                    return outcome;
                }
                Event::Wait(stated) => {
                    let wait = self.on_bad(stated);
                    if read_only && retries < 6 {
                        retries += 1;
                        eprintln!("{}", retry_line(request, &outcome, wait));
                        // the wait itself is taken by `acquire`, for every thread alike
                        continue;
                    }
                    return outcome;
                }
            }
        }
    }
}

/// A fake clock for tests: time advances only by sleeps and by `advance`.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub struct FakeClock {
        base: Instant,
        now_nanos: AtomicU64,
        unix: AtomicU64,
        sleeps: Mutex<Vec<Duration>>,
    }
    impl FakeClock {
        pub fn new() -> Self {
            Self {
                base: Instant::now(),
                now_nanos: AtomicU64::new(0),
                unix: AtomicU64::new(1_700_000_000),
                sleeps: Mutex::new(Vec::new()),
            }
        }
        pub fn advance(&self, d: Duration) {
            self.now_nanos
                .fetch_add(d.as_nanos() as u64, Ordering::SeqCst);
            self.unix.fetch_add(d.as_secs(), Ordering::SeqCst);
        }
        pub fn sleeps(&self) -> Vec<Duration> {
            self.sleeps.lock().unwrap().clone()
        }
    }
    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.base + Duration::from_nanos(self.now_nanos.load(Ordering::SeqCst))
        }
        fn sleep(&self, duration: Duration) {
            self.sleeps.lock().unwrap().push(duration);
            self.advance(duration);
        }
        fn unix_secs(&self) -> f64 {
            self.unix.load(Ordering::SeqCst) as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeClock;
    use super::*;
    use cidf::TransportKind;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[derive(Clone)]
    enum Outcome {
        Status(u16, Vec<(String, String)>),
        Fail(TransportKind),
    }

    struct Scripted {
        outcomes: Mutex<VecDeque<Outcome>>,
        calls: Arc<AtomicU32>,
    }
    impl Scripted {
        fn new(outcomes: Vec<Outcome>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                calls: Arc::new(AtomicU32::new(0)),
            }
        }
    }
    impl Http for Scripted {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let outcome = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted outcome");
            match outcome {
                Outcome::Status(status, headers) => Ok(Response {
                    status,
                    headers,
                    body: b"{}".to_vec(),
                    url: request.url.clone(),
                }),
                Outcome::Fail(kind) => Err(Error::Transport {
                    kind,
                    detail: "cut".into(),
                }),
            }
        }
    }

    fn ok() -> Outcome {
        Outcome::Status(200, vec![])
    }
    fn get() -> Request {
        Request::new(Method::Get, "https://forge.example/api/v1/orgs")
    }
    fn post() -> Request {
        Request::new(Method::Post, "https://forge.example/api/v1/orgs/team/repos")
    }

    #[test]
    fn it_starts_at_one_and_grows_on_success() {
        let inner = Scripted::new(vec![ok(), ok(), ok(), ok()]);
        let clock = Arc::new(FakeClock::new());
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock)));
        assert_eq!(adaptive.limit(), 1);
        adaptive.send(&get()).unwrap();
        assert_eq!(adaptive.limit(), 2);
        adaptive.send(&get()).unwrap();
        adaptive.send(&get()).unwrap();
        assert_eq!(adaptive.limit(), 3);
        adaptive.send(&get()).unwrap();
        assert_eq!(adaptive.limit(), 3);
    }

    // A clock wrapper so the test can keep a handle to the same fake clock
    // the transport sleeps on.
    struct FakeClockShim(Arc<FakeClock>);
    impl Clock for FakeClockShim {
        fn now(&self) -> Instant {
            self.0.now()
        }
        fn sleep(&self, d: Duration) {
            self.0.sleep(d)
        }
        fn unix_secs(&self) -> f64 {
            self.0.unix_secs()
        }
    }

    #[test]
    fn a_429_halves_and_retries_after_the_stated_wait() {
        let clock = Arc::new(FakeClock::new());
        let inner = Arc::new(Scripted::new(vec![
            ok(),
            ok(),
            ok(),
            Outcome::Status(429, vec![("retry-after".into(), "7".into())]),
            ok(),
        ]));
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock.clone())));
        for _ in 0..3 {
            adaptive.send(&get()).unwrap();
        }
        assert_eq!(adaptive.limit(), 3);
        let answer = adaptive.send(&get()).unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(clock.sleeps(), [Duration::from_secs(7)]);
    }

    #[test]
    fn a_stated_wait_is_taken_once_by_the_gate_and_not_again_by_the_next_request() {
        let clock = Arc::new(FakeClock::new());
        let inner = Arc::new(Scripted::new(vec![
            Outcome::Status(429, vec![("retry-after".into(), "5".into())]),
            ok(),
            ok(),
        ]));
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock.clone())));
        adaptive.send(&get()).unwrap();
        adaptive.send(&get()).unwrap();
        assert_eq!(clock.sleeps(), [Duration::from_secs(5)]);
    }

    #[test]
    fn a_500_and_a_transport_error_halve_and_retry_a_read() {
        for bad in [
            Outcome::Status(500, vec![]),
            Outcome::Fail(TransportKind::Timeout),
        ] {
            let clock = Arc::new(FakeClock::new());
            let inner = Arc::new(Scripted::new(vec![ok(), bad, ok()]));
            let calls = inner.calls.clone();
            let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock)));
            adaptive.send(&get()).unwrap();
            adaptive.send(&get()).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 3);
        }
    }

    #[test]
    fn a_write_is_never_retried() {
        let clock = Arc::new(FakeClock::new());
        let inner = Arc::new(Scripted::new(vec![Outcome::Status(500, vec![])]));
        let calls = inner.calls.clone();
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock)));
        let answer = adaptive.send(&post()).unwrap();
        assert_eq!(answer.status, 500);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn six_failures_in_a_row_return_the_last_answer() {
        let clock = Arc::new(FakeClock::new());
        let inner = Arc::new(Scripted::new(vec![Outcome::Status(500, vec![]); 7]));
        let calls = inner.calls.clone();
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock)));
        let answer = adaptive.send(&get()).unwrap();
        assert_eq!(answer.status, 500);
        assert_eq!(calls.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn a_slow_answer_above_three_times_the_baseline_halves() {
        let clock = Arc::new(FakeClock::new());
        let mut outcomes = vec![ok(); 8];
        outcomes.push(ok()); // the slow answer itself (still a 200)
        outcomes.push(ok()); // its retry
        let inner = Arc::new(SlowScript {
            clock: clock.clone(),
            calls: Arc::new(AtomicU32::new(0)),
            outcomes: Mutex::new(outcomes.into()),
        });
        let adaptive = Adaptive::with_clock(inner, Box::new(FakeClockShim(clock.clone())));
        for _ in 0..8 {
            adaptive.send(&get()).unwrap();
        }
        assert_eq!(adaptive.limit(), 4);
        adaptive.send(&get()).unwrap();
        assert_eq!(adaptive.limit(), 2);
    }

    struct SlowScript {
        clock: Arc<FakeClock>,
        calls: Arc<AtomicU32>,
        outcomes: Mutex<VecDeque<Outcome>>,
    }
    impl Http for SlowScript {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            // First eight answers take 10ms; the ninth takes 100ms; its retry 10ms.
            self.clock.advance(if n == 8 {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(10)
            });
            match self.outcomes.lock().unwrap().pop_front().unwrap() {
                Outcome::Status(status, headers) => Ok(Response {
                    status,
                    headers,
                    body: b"{}".to_vec(),
                    url: request.url.clone(),
                }),
                Outcome::Fail(kind) => Err(Error::Transport {
                    kind,
                    detail: "cut".into(),
                }),
            }
        }
    }

    struct Counting {
        current: AtomicU32,
        max: AtomicU32,
    }
    impl Http for Counting {
        fn send(&self, request: &Request) -> cidf::Result<Response> {
            let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.max.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            self.current.fetch_sub(1, Ordering::SeqCst);
            Ok(Response {
                status: 200,
                headers: vec![],
                body: b"{}".to_vec(),
                url: request.url.clone(),
            })
        }
    }

    #[test]
    fn the_in_flight_count_never_exceeds_the_limit() {
        let inner = Arc::new(Counting {
            current: AtomicU32::new(0),
            max: AtomicU32::new(0),
        });
        let adaptive = Arc::new(Adaptive::new(inner.clone()));
        let mut handles = Vec::new();
        for _ in 0..12 {
            let adaptive = adaptive.clone();
            handles.push(std::thread::spawn(move || {
                adaptive.send(&get()).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert!(
            inner.max.load(Ordering::SeqCst) <= adaptive.limit(),
            "max {} limit {}",
            inner.max.load(Ordering::SeqCst),
            adaptive.limit()
        );
        assert!(
            inner.max.load(Ordering::SeqCst) > 1,
            "it did run concurrently"
        );
    }
}

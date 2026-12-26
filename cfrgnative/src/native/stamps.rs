//! What did not change is not compared again. Per repository a stamp is kept: a hash of its placement row, of what the forge's
//! repository listing says about it (`updated_at` and the settings), and of the run itself (the program file, the placement's
//! policies, the organisations the gate expects `flagged`), written only after a wholly good pass. For the settings pass the
//! row also says whether the gate's catalogue lists the repository. A repository whose stamp still fits gets the rows of
//! that pass again, marked `unchanged`, without a request. A change made by hand at a provider does not move the hash: each run
//! also compares the longest-uncompared [`ROLLING_RUNS`]th of the repositories, so every one is compared again within that many
//! runs. The book is saved after every repository, so a run that is cut off goes on where it stopped.
use cfrgf::{
    endpoint::Endpoint,
    http::{Request, Response, Transport},
};
use cfrgl::Result;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
};

/// Every repository is compared again within this many runs (nightly: a week).
pub const ROLLING_RUNS: usize = 7;

/// The fields of a listing item that a pass reads or that move when the repository does.
const LISTED: [&str; 16] = [
    "id",
    "full_name",
    "updated_at",
    "description",
    "website",
    "private",
    "internal",
    "default_branch",
    "archived",
    "has_wiki",
    "has_issues",
    "has_actions",
    "topics",
    "empty",
    "mirror",
    "fork",
];

/// One repository's turn in a run.
pub struct Turn {
    /// The index in the caller's list.
    pub index: usize,
    /// The repository's name, lower case.
    pub key: String,
    /// What a good pass stamps; none when the listing did not show the repository (it is then always compared).
    pub hash: Option<String>,
    /// Compare it; otherwise [`Stamps::rows`] stands for the pass.
    pub compare: bool,
}

/// A comparison that has started and is not yet recorded.
pub struct Open {
    key: String,
    hash: Option<String>,
    /// The first report row of this repository.
    from: usize,
    /// Whether the run was already incomplete before it.
    incomplete: bool,
}

/// The stamps of one step, in one file.
pub struct Stamps {
    file: Option<PathBuf>,
    book: Value,
    salt: String,
    /// The program and the run's inputs apart, to say which of the two moved.
    image: String,
    policy: String,
    listed: BTreeMap<String, String>,
}

fn digest(parts: &[&str]) -> String {
    let mut hasher = DefaultHasher::new();
    parts.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// The identity of the running program: another build compares everything again.
fn program() -> String {
    let mut hasher = DefaultHasher::new();
    if let Ok(bytes) = std::env::current_exe().and_then(std::fs::read) {
        bytes.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

impl Stamps {
    /// The book `<dir>/stamps-<name>.json`; without a directory nothing is stamped and everything is compared. `inputs` are
    /// whatever else decides what a pass does (policies, flagged organisations, selection).
    pub fn open(dir: Option<&Path>, name: &str, inputs: &[&str]) -> Self {
        let file = dir.map(|d| d.join(format!("stamps-{name}.json")));
        let read = file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or(Value::Null);
        // Only entries of the right shape are taken over: anything else compares again.
        let mut book = json!({"repositories":{}, "probes":{}});
        for part in ["repositories", "probes"] {
            for (key, entry) in read[part].as_object().into_iter().flatten() {
                if entry.is_object() {
                    book[part][key] = entry.clone();
                }
            }
        }
        let salt = match file {
            Some(_) => {
                let program = program();
                let mut all = vec![program.as_str()];
                all.extend(inputs);
                (digest(&all), digest(&[&program]), digest(inputs))
            }
            None => Default::default(),
        };
        let (salt, image, policy) = salt;
        Self {
            file,
            book,
            salt,
            image,
            policy,
            listed: BTreeMap::new(),
        }
    }

    /// The hash a good pass over `key` would stamp now.
    fn hash(&self, key: &str, row: &str) -> Option<String> {
        self.file.as_ref()?;
        let listed = self.listed.get(key)?;
        Some(digest(&[&self.salt, listed, row]))
    }

    /// The order of a run over `repositories` (name and placement row): what is unchanged and not due comes first (it costs
    /// nothing), then what has to be compared, the longest untried first.
    pub fn turns(&self, repositories: &[(String, String)]) -> Vec<Turn> {
        let mut turns: Vec<Turn> = repositories
            .iter()
            .enumerate()
            .map(|(index, (name, row))| {
                let key = name.to_ascii_lowercase();
                let hash = self.hash(&key, row);
                let stamped = self.book["repositories"][&key]["hash"].as_str();
                let compare = hash.is_none() || hash.as_deref() != stamped;
                Turn {
                    index,
                    key,
                    hash,
                    compare,
                }
            })
            .collect();
        if self.file.is_none() {
            return turns;
        }
        let tried = |turn: &Turn| {
            self.book["repositories"][&turn.key]["tried"]
                .as_u64()
                .unwrap_or(0)
        };
        let share = turns.len().div_ceil(ROLLING_RUNS);
        let mut unchanged: Vec<usize> = (0..turns.len()).filter(|i| !turns[*i].compare).collect();
        unchanged.sort_by_key(|i| tried(&turns[*i]));
        for i in unchanged.into_iter().take(share) {
            turns[i].compare = true;
        }
        turns.sort_by_key(|t| (t.compare, if t.compare { tried(t) } else { 0 }));
        turns
    }

    /// Why each turn is compared or not, as counts, for the pass's summary: `no_stamp` (never passed wholly good),
    /// `image` (another program), `policy` (another policy of the run), `repository_changed` (its listing or its row),
    /// `rolling` (nothing changed, its turn of the seventh). `null` without a book. Call before the first turn starts.
    pub fn why(&self, turns: &[Turn]) -> Value {
        if self.file.is_none() {
            return Value::Null;
        }
        let mut counts: BTreeMap<&str, u64> = [
            "unchanged",
            "no_stamp",
            "image",
            "policy",
            "repository_changed",
            "rolling",
        ]
        .into_iter()
        .map(|name| (name, 0))
        .collect();
        for turn in turns {
            let entry = &self.book["repositories"][&turn.key];
            let why = if !turn.compare {
                "unchanged"
            } else if entry["hash"].is_null() {
                "no_stamp"
            } else if entry["hash"].as_str() == turn.hash.as_deref() {
                "rolling"
            } else if entry["image"] != self.image.as_str() {
                "image"
            } else if entry["policy"] != self.policy.as_str() {
                "policy"
            } else {
                "repository_changed"
            };
            *counts.entry(why).or_default() += 1;
        }
        json!(counts)
    }

    /// Whether the last pass over `key` was not good: it failed, left something open or never ended.
    pub fn unsettled(&self, key: &str) -> bool {
        self.book["repositories"]
            .get(key)
            .is_some_and(|entry| entry["hash"].is_null())
    }

    /// The rows of the last pass over `key`, marked `unchanged`.
    pub fn rows(&self, key: &str) -> Vec<Value> {
        let mut rows = self.book["repositories"][key]["rows"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for row in &mut rows {
            row["unchanged"] = json!(true);
        }
        rows
    }

    /// Starts the comparison of `turn`: `incomplete` is cleared so that [`Self::close`] sees this repository's verdict alone.
    /// The attempt is saved first: a repository whose pass ends the whole run goes to the back of the next one instead of
    /// ending that one before the others.
    pub fn start(
        &mut self,
        turn: &Turn,
        report: &[Value],
        incomplete: &mut bool,
        now: u64,
    ) -> Open {
        if self.file.is_some() {
            let entry = &mut self.book["repositories"][&turn.key];
            entry["hash"] = Value::Null;
            entry["tried"] = json!(now);
            self.save();
        }
        Open {
            key: turn.key.clone(),
            hash: turn.hash.clone(),
            from: report.len(),
            incomplete: std::mem::take(incomplete),
        }
    }

    /// Records a finished comparison: the stamp only when `good` holds for its rows and it left the run complete.
    pub fn close(
        &mut self,
        open: Option<Open>,
        report: &[Value],
        incomplete: &mut bool,
        good: fn(&Value) -> bool,
        now: u64,
    ) {
        let Some(open) = open else { return };
        let rows = &report[open.from..];
        let clean = !*incomplete && rows.iter().all(good);
        *incomplete |= open.incomplete;
        if self.file.is_none() {
            return;
        }
        self.book["repositories"][&open.key] = json!({
            "hash": open.hash.filter(|_| clean),
            "tried": now,
            "rows": rows,
            "image": self.image,
            "policy": self.policy,
        });
        self.save();
    }

    /// Writes the book whole (a failure only costs the next run a comparison, so it is logged and passed over).
    fn save(&self) {
        let Some(file) = &self.file else { return };
        let written = (|| -> Result<()> {
            let parent = file.parent().ok_or("No stamp directory")?;
            let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(&mut temporary, &self.book)?;
            temporary.persist(file)?;
            Ok(())
        })();
        if let Err(error) = written {
            eprintln!("stamps not written to {}: {error}", file.display());
        }
    }

    /// A transport that notes what the source's repository listing says and answers the `.gitattributes` probe of a repository
    /// that did not move from the book.
    pub fn tap<'a>(&'a mut self, inner: &'a mut dyn Transport, source: &Endpoint) -> Tap<'a> {
        Tap {
            stamps: self,
            inner,
            origin: source.origin.clone(),
        }
    }
}

/// See [`Stamps::tap`].
pub struct Tap<'a> {
    stamps: &'a mut Stamps,
    inner: &'a mut dyn Transport,
    origin: String,
}

/// The repository (lower case) a `.gitattributes` probe asks about.
fn probed(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/v1/repos/")?;
    let (repository, _) = rest.split_once("/contents/.gitattributes")?;
    Some(repository.to_ascii_lowercase())
}

impl Transport for Tap<'_> {
    fn send(&mut self, request: Request) -> Result<Response> {
        if request.method != "GET" || request.endpoint.origin != self.origin {
            return self.inner.send(request);
        }
        let probe = probed(&request.path)
            .filter(|_| self.stamps.file.is_some())
            .and_then(|key| {
                let listed = self.stamps.listed.get(&key)?;
                Some((key, digest(&[&request.path, listed])))
            });
        if let Some((key, hash)) = &probe {
            let kept = &self.stamps.book["probes"][key];
            if kept["hash"] == hash.as_str() {
                return Ok(Response {
                    status: kept["status"].as_u64().unwrap_or(0) as u16,
                    body: kept["body"].clone(),
                });
            }
        }
        let listing = request.path.starts_with("/api/v1/repos/search?");
        let response = self.inner.send(request)?;
        if listing {
            for item in response.body["data"].as_array().into_iter().flatten() {
                if let Some(name) = item["full_name"].as_str() {
                    let fields: Vec<&Value> = LISTED.iter().map(|f| &item[*f]).collect();
                    self.stamps
                        .listed
                        .insert(name.to_ascii_lowercase(), json!(fields).to_string());
                }
            }
        }
        if let Some((key, hash)) = probe {
            if matches!(response.status, 200 | 404) {
                self.stamps.book["probes"][key] =
                    json!({"hash": hash, "status": response.status, "body": response.body});
            }
        }
        Ok(response)
    }
    fn resolve(&mut self, scope: &str) -> Result<()> {
        self.inner.resolve(scope)
    }
    fn note(&mut self, kind: &str, key: &str, value: &str) -> Result<()> {
        self.inner.note(kind, key, value)
    }
    fn recorded(&self, kind: &str, key: &str) -> Option<String> {
        self.inner.recorded(kind, key)
    }
    fn credential(&self, env: &str, path: &str) -> Option<String> {
        self.inner.credential(env, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The forge as recorded answers: one listing page and a `.gitattributes` probe.
    struct Recorded {
        repositories: Vec<Value>,
        requests: Vec<String>,
    }

    impl Transport for Recorded {
        fn send(&mut self, request: Request) -> Result<Response> {
            self.requests.push(request.path.clone());
            let body = if request.path.starts_with("/api/v1/repos/search?") {
                json!({"data": self.repositories})
            } else {
                json!({"message": "absent"})
            };
            let status = if body["data"].is_array() { 200 } else { 404 };
            Ok(Response { status, body })
        }
    }

    fn item(n: usize, updated: &str) -> Value {
        json!({"id": n, "full_name": format!("o/r{n}"), "updated_at": updated, "stars_count": n})
    }

    fn forge(n: usize) -> Recorded {
        Recorded {
            repositories: (0..n).map(|i| item(i, "t0")).collect(),
            requests: Vec::new(),
        }
    }

    fn source() -> Endpoint {
        Endpoint {
            origin: "https://forge.example".into(),
            token_env: "T".into(),
        }
    }

    fn get(path: &str) -> Request {
        Request {
            endpoint: source(),
            auth: cfrgf::http::Auth::Token,
            method: "GET",
            path: path.into(),
            body: None,
            scope: "s".into(),
            creation: false,
        }
    }

    fn good(row: &Value) -> bool {
        row["state"] == "configured"
    }

    /// One run as the passes do it: list, then each repository in turn; `limit` cuts the run after that many
    /// comparisons; `bad` fails. Returns the compared repositories and the whole report.
    fn run(
        dir: &Path,
        io: &mut Recorded,
        at: u64,
        limit: usize,
        bad: &str,
    ) -> (Vec<String>, Vec<Value>) {
        let mut book = Stamps::open(Some(dir), "test", &["policy"]);
        book.tap(io, &source())
            .send(get("/api/v1/repos/search?limit=50&page=1"))
            .unwrap();
        let rows: Vec<(String, String)> = io
            .repositories
            .iter()
            .map(|r| (r["full_name"].as_str().unwrap().into(), "row".into()))
            .collect();
        let (mut report, mut compared, mut incomplete) = (Vec::new(), Vec::new(), false);
        let mut open = None;
        for turn in book.turns(&rows) {
            book.close(open.take(), &report, &mut incomplete, good, at);
            if !turn.compare {
                report.extend(book.rows(&turn.key));
                continue;
            }
            if compared.len() == limit {
                // The job is killed here: nothing more is recorded.
                break;
            }
            open = Some(book.start(&turn, &report, &mut incomplete, at));
            compared.push(turn.key.clone());
            let state = if turn.key == bad {
                "error"
            } else {
                "configured"
            };
            report.push(json!({"source": turn.key, "state": state}));
        }
        book.close(open.take(), &report, &mut incomplete, good, at);
        (compared, report)
    }

    #[test]
    fn a_run_where_nothing_changed_compares_only_the_rolling_seventh() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(70);
        assert_eq!(run(dir.path(), &mut io, 1, usize::MAX, "").0.len(), 70);
        // Stars are not read by a pass: they do not move the hash.
        io.repositories[3]["stars_count"] = json!(99);
        let (compared, report) = run(dir.path(), &mut io, 2, usize::MAX, "");
        assert_eq!(compared.len(), 10);
        // The report stays whole: what was not compared stands as it was, marked.
        assert_eq!(report.len(), 70);
        assert_eq!(report.iter().filter(|r| r["unchanged"] == true).count(), 60);
    }

    #[test]
    fn a_changed_repository_and_a_failing_one_are_compared() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(14);
        run(dir.path(), &mut io, 1, usize::MAX, "o/r13");
        io.repositories[9] = item(9, "t1");
        let (compared, _) = run(dir.path(), &mut io, 2, usize::MAX, "o/r13");
        assert!(compared.contains(&"o/r9".to_string()) && compared.contains(&"o/r13".to_string()));
        assert_eq!(compared.len(), 4, "the two and a seventh of fourteen");
        // A failure is never stamped: it is compared until a pass is good.
        assert!(run(dir.path(), &mut io, 3, usize::MAX, "")
            .0
            .contains(&"o/r13".to_string()));
        assert!(!run(dir.path(), &mut io, 4, usize::MAX, "")
            .0
            .contains(&"o/r13".to_string()));
    }

    #[test]
    fn another_policy_compares_everything() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(7);
        run(dir.path(), &mut io, 1, usize::MAX, "");
        let mut book = Stamps::open(Some(dir.path()), "test", &["another policy"]);
        book.tap(&mut io, &source())
            .send(get("/api/v1/repos/search?limit=50&page=1"))
            .unwrap();
        let rows: Vec<(String, String)> =
            (0..7).map(|i| (format!("o/r{i}"), "row".into())).collect();
        assert!(book.turns(&rows).iter().all(|t| t.compare));
    }

    #[test]
    fn a_repository_left_over_keeps_the_rows_of_its_last_pass() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(5);
        run(dir.path(), &mut io, 1, usize::MAX, "o/r2");
        let book = Stamps::open(Some(dir.path()), "test", &["policy"]);
        assert!(book.unsettled("o/r2") && !book.unsettled("o/r1") && !book.unsettled("o/new"));
        assert_eq!(book.rows("o/r2")[0]["state"], "error");
    }

    #[test]
    fn a_failing_repository_left_for_the_deadline_is_still_seen() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(5);
        let (_, first) = run(dir.path(), &mut io, 1, usize::MAX, "o/r2");
        assert_eq!(first.iter().filter(|r| r["state"] == "error").count(), 1);
        // The next run is late from its first comparison on: the pass then only asks the book for the rows.
        let mut book = Stamps::open(Some(dir.path()), "test", &["policy"]);
        book.tap(&mut io, &source())
            .send(get("/api/v1/repos/search?limit=50&page=1"))
            .unwrap();
        let rows: Vec<(String, String)> =
            (0..5).map(|i| (format!("o/r{i}"), "row".into())).collect();
        let report: Vec<Value> = book
            .turns(&rows)
            .iter()
            .flat_map(|t| book.rows(&t.key))
            .collect();
        assert!(
            report.iter().any(|r| r["source"] == "o/r2"),
            "the failing repository has no row at all: {report:?}"
        );
    }

    #[test]
    fn the_summary_says_why_a_stamp_did_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(14);
        run(dir.path(), &mut io, 1, usize::MAX, "o/r13");
        io.repositories[9] = item(9, "t1");
        let why = |io: &mut Recorded, policy: &str| {
            let mut book = Stamps::open(Some(dir.path()), "test", &[policy]);
            book.tap(io, &source())
                .send(get("/api/v1/repos/search?limit=50&page=1"))
                .unwrap();
            let rows: Vec<(String, String)> =
                (0..14).map(|i| (format!("o/r{i}"), "row".into())).collect();
            book.why(&book.turns(&rows))
        };
        assert_eq!(
            why(&mut io, "policy"),
            json!({"unchanged":10, "no_stamp":1, "image":0, "policy":0, "repository_changed":1, "rolling":2})
        );
        assert_eq!(why(&mut io, "another")["policy"], 13);
        // Another program wrote the book.
        let file = dir.path().join("stamps-test.json");
        let mut book: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        for (_, entry) in book["repositories"].as_object_mut().unwrap() {
            entry["image"] = json!("former");
            if entry["hash"].is_string() {
                entry["hash"] = json!("former");
            }
        }
        std::fs::write(&file, book.to_string()).unwrap();
        assert_eq!(why(&mut io, "policy")["image"], 13);
        assert_eq!(Stamps::open(None, "test", &[]).why(&[]), Value::Null);
    }

    #[test]
    fn a_damaged_book_compares_everything() {
        for text in [
            "",
            "{",
            "[]",
            "null",
            r#"{"repositories":{"o/r0":7}}"#,
            r#"{"repositories":[]}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("stamps-test.json"), text).unwrap();
            assert_eq!(
                run(dir.path(), &mut forge(3), 1, usize::MAX, "").0.len(),
                3,
                "{text}"
            );
        }
    }

    #[test]
    fn a_cut_off_run_goes_on_where_it_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(20);
        let first = run(dir.path(), &mut io, 1, 8, "").0;
        let second = run(dir.path(), &mut io, 2, usize::MAX, "").0;
        // The twelve that were left come first; the rolling share of the eight follows.
        assert!(
            second[..12].iter().all(|k| !first.contains(k)),
            "{second:?}"
        );
        assert_eq!(second.len(), 12 + 3);
    }

    #[test]
    fn a_repository_that_ended_the_run_does_not_come_first_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(5);
        let mut book = Stamps::open(Some(dir.path()), "test", &["policy"]);
        book.tap(&mut io, &source())
            .send(get("/api/v1/repos/search?limit=50&page=1"))
            .unwrap();
        let rows: Vec<(String, String)> =
            (0..5).map(|i| (format!("o/r{i}"), "row".into())).collect();
        let turn = &book.turns(&rows)[0];
        let mut incomplete = false;
        // Started, never closed: the run ended inside this repository.
        book.start(turn, &[], &mut incomplete, 1);
        let next = run(dir.path(), &mut io, 2, usize::MAX, "").0;
        assert_eq!(next.last().map(String::as_str), Some("o/r0"));
    }

    #[test]
    fn every_repository_is_compared_again_within_seven_runs() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(23);
        run(dir.path(), &mut io, 1, usize::MAX, "");
        let mut seen = std::collections::BTreeSet::new();
        for day in 2..2 + ROLLING_RUNS as u64 {
            seen.extend(run(dir.path(), &mut io, day, usize::MAX, "").0);
        }
        assert_eq!(seen.len(), 23);
    }

    #[test]
    fn the_probe_of_an_unmoved_repository_is_answered_from_the_book() {
        let dir = tempfile::tempdir().unwrap();
        let mut io = forge(1);
        let probe = "/api/v1/repos/o/r0/contents/.gitattributes?ref=main";
        let ask = |io: &mut Recorded| {
            let mut book = Stamps::open(Some(dir.path()), "p", &[]);
            let mut tap = book.tap(io, &source());
            tap.send(get("/api/v1/repos/search?limit=50&page=1"))
                .unwrap();
            assert_eq!(tap.send(get(probe)).unwrap().status, 404);
            book.save();
        };
        ask(&mut io);
        ask(&mut io);
        assert_eq!(io.requests.iter().filter(|p| *p == probe).count(), 1);
        io.repositories[0] = item(0, "t1");
        ask(&mut io);
        assert_eq!(io.requests.iter().filter(|p| *p == probe).count(), 2);
    }

    #[test]
    fn without_a_directory_everything_is_compared_and_nothing_written() {
        let mut book = Stamps::open(None, "test", &[]);
        let rows = vec![("o/r".to_string(), "row".to_string())];
        let turns = book.turns(&rows);
        assert!(turns[0].compare);
        let mut incomplete = true;
        let open = book.start(&turns[0], &[], &mut incomplete, 1);
        assert!(!incomplete);
        book.close(Some(open), &[], &mut incomplete, good, 1);
        assert!(incomplete, "the run's verdict is kept");
    }
}
